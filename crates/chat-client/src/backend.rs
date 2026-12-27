use crate::app_state::{FileTransferItem, FileTransferStatus, PeerP2pStatus, TransferDirection};
use chat_p2p::transfer::compute_file_sha256;
use chat_p2p::{P2pEngine, P2pEvent};
use chat_protocol::{
    ChatMessage, ClientPacket, ConversationSummary, FriendInfo, FriendRequestItem, P2pPurpose,
    ServerPacket, UserProfile,
};
use futures::channel::mpsc as futures_mpsc;
use futures_util::{SinkExt, StreamExt};
use std::collections::HashMap;
use std::net::{SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Mutex, mpsc as tokio_mpsc};
use tokio_tungstenite::tungstenite::Message;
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
    MessageDelivered(ChatMessage),
    StunUpdated {
        local_addr: SocketAddr,
        reflexive_addr: Option<SocketAddr>,
    },
    PeerP2pStatusChanged {
        peer_user_id: String,
        status: PeerP2pStatus,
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
    },
    FileTransfer {
        transfer_id: String,
        peer_user_id: String,
        file_path: PathBuf,
        file_name: String,
        file_size: u64,
        file_sha256: String,
    },
}

struct ActiveWs {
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
    });

    let pending_sessions: Arc<Mutex<HashMap<String, PendingInitiatedSession>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let current_user_id: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let current_server_host: Arc<Mutex<String>> = Arc::new(Mutex::new("127.0.0.1".to_string()));
    let (ws_in_tx, mut ws_in_rx) = tokio_mpsc::unbounded_channel::<WsIncoming>();
    let mut active_ws: Option<ActiveWs> = None;

    loop {
        tokio::select! {
            Some(cmd) = cmd_rx.recv() => {
                match cmd {
                    BackendCommand::Login { server_url, username, password } => {
                        if let Some(old) = active_ws.take() {
                            old.shutdown();
                        }
                        *current_server_host.lock().await = extract_host(&server_url);
                        match connect_ws(&server_url, ws_in_tx.clone()).await {
                            Ok(ws) => {
                                let _ = ws.out_tx.send(ClientPacket::Login { username, password });
                                active_ws = Some(ws);
                            }
                            Err(e) => {
                                let _ = ui_tx.unbounded_send(UiEvent::AuthError(format!(
                                    "无法连接聊天服务器 ({server_url}): {e}"
                                )));
                            }
                        }
                    }
                    BackendCommand::Register { server_url, username, nickname, password } => {
                        if let Some(old) = active_ws.take() {
                            old.shutdown();
                        }
                        *current_server_host.lock().await = extract_host(&server_url);
                        match connect_ws(&server_url, ws_in_tx.clone()).await {
                            Ok(ws) => {
                                let _ = ws.out_tx.send(ClientPacket::Register { username, nickname, password });
                                active_ws = Some(ws);
                            }
                            Err(e) => {
                                let _ = ui_tx.unbounded_send(UiEvent::AuthError(format!(
                                    "无法连接聊天服务器 ({server_url}): {e}"
                                )));
                            }
                        }
                    }
                    BackendCommand::Disconnect => {
                        if let Some(old) = active_ws.take() {
                            old.shutdown();
                        }
                        *current_user_id.lock().await = None;
                        pending_sessions.lock().await.clear();
                    }
                    BackendCommand::SearchUsers { query } => {
                        send_ws(&active_ws, ClientPacket::SearchUsers { query });
                    }
                    BackendCommand::SendFriendRequest { to_user_id, greeting } => {
                        send_ws(&active_ws, ClientPacket::SendFriendRequest { to_user_id, greeting });
                    }
                    BackendCommand::RespondFriendRequest { request_id, accept } => {
                        send_ws(&active_ws, ClientPacket::RespondFriendRequest { request_id, accept });
                    }
                    BackendCommand::LoadHistory { peer_user_id } => {
                        send_ws(&active_ws, ClientPacket::LoadHistory { peer_user_id, limit: 150 });
                    }
                    BackendCommand::MarkRead { peer_user_id } => {
                        send_ws(&active_ws, ClientPacket::MarkRead { peer_user_id });
                    }
                    BackendCommand::SendTextMessage { to_user_id, content } => {
                        send_ws(&active_ws, ClientPacket::SendTextMessage {
                            client_msg_id: Uuid::new_v4().to_string(),
                            to_user_id,
                            content,
                        });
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
                    BackendCommand::ProbeP2p { peer_user_id } => {
                        let Some(ws_tx) = active_ws.as_ref().map(|w| w.out_tx.clone()) else {
                            continue;
                        };
                        let p2p_c = p2p.clone();
                        let pending_c = pending_sessions.clone();
                        let ui_c = ui_tx.clone();
                        tokio::spawn(async move {
                            let session_id = Uuid::new_v4().to_string();
                            let _ = ui_c.unbounded_send(UiEvent::PeerP2pStatusChanged {
                                peer_user_id: peer_user_id.clone(),
                                status: PeerP2pStatus::Punching,
                            });
                            let candidates = p2p_c.discover_candidates().await;
                            pending_c.lock().await.insert(
                                session_id.clone(),
                                PendingInitiatedSession::Probe {
                                    peer_user_id: peer_user_id.clone(),
                                },
                            );
                            let _ = ws_tx.send(ClientPacket::P2pOffer {
                                session_id: session_id.clone(),
                                to_user_id: peer_user_id.clone(),
                                purpose: P2pPurpose::ConnectivityProbe,
                                candidates,
                                cert_sha256: p2p_c.cert_sha256().to_string(),
                            });
                            spawn_signaling_timeout(pending_c, ui_c, session_id, peer_user_id, None);
                        });
                    }
                    BackendCommand::SendFile { peer_user_id, file_path } => {
                        let Some(ws_tx) = active_ws.as_ref().map(|w| w.out_tx.clone()) else {
                            continue;
                        };
                        let p2p_c = p2p.clone();
                        let pending_c = pending_sessions.clone();
                        let ui_c = ui_tx.clone();
                        tokio::spawn(async move {
                            let file_name = file_path
                                .file_name()
                                .and_then(|s| s.to_str())
                                .unwrap_or("file.bin")
                                .to_string();

                            let (file_size, file_sha256) = match compute_file_sha256(&file_path).await {
                                Ok(v) => v,
                                Err(e) => {
                                    let _ = ui_c.unbounded_send(UiEvent::Toast {
                                        message: format!("无法读取本地文件: {e}"),
                                        is_error: true,
                                    });
                                    return;
                                }
                            };

                            let session_id = Uuid::new_v4().to_string();
                            let transfer_id = Uuid::new_v4().to_string();
                            let now = chrono::Utc::now().timestamp_millis();

                            let _ = ui_c.unbounded_send(UiEvent::PeerP2pStatusChanged {
                                peer_user_id: peer_user_id.clone(),
                                status: PeerP2pStatus::Punching,
                            });
                            let _ = ui_c.unbounded_send(UiEvent::FileTransferUpserted(FileTransferItem {
                                transfer_id: transfer_id.clone(),
                                peer_user_id: peer_user_id.clone(),
                                direction: TransferDirection::Outgoing,
                                file_name: file_name.clone(),
                                file_size,
                                local_source_path: Some(file_path.clone()),
                                status: FileTransferStatus::Punching,
                                created_at_ms: now,
                            }));

                            let candidates = p2p_c.discover_candidates().await;
                            pending_c.lock().await.insert(
                                session_id.clone(),
                                PendingInitiatedSession::FileTransfer {
                                    transfer_id: transfer_id.clone(),
                                    peer_user_id: peer_user_id.clone(),
                                    file_path,
                                    file_name: file_name.clone(),
                                    file_size,
                                    file_sha256: file_sha256.clone(),
                                },
                            );

                            let _ = ws_tx.send(ClientPacket::P2pOffer {
                                session_id: session_id.clone(),
                                to_user_id: peer_user_id.clone(),
                                purpose: P2pPurpose::FileTransfer {
                                    transfer_id: transfer_id.clone(),
                                    file_name,
                                    file_size,
                                    file_sha256,
                                },
                                candidates,
                                cert_sha256: p2p_c.cert_sha256().to_string(),
                            });

                            spawn_signaling_timeout(
                                pending_c,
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
                    WsIncoming::Closed(reason) => {
                        active_ws = None;
                        *current_user_id.lock().await = None;
                        let _ = ui_tx.unbounded_send(UiEvent::Disconnected(reason));
                    }
                    WsIncoming::Packet(pkt) => {
                        handle_server_packet(
                            pkt,
                            &active_ws,
                            &p2p,
                            &pending_sessions,
                            &current_user_id,
                            &current_server_host,
                            &ui_tx,
                        )
                        .await;
                    }
                }
            }

            Some(p2p_ev) = p2p_rx.recv() => {
                handle_p2p_event(p2p_ev, &ui_tx);
            }
        }
    }
}

async fn handle_server_packet(
    pkt: ServerPacket,
    active_ws: &Option<ActiveWs>,
    p2p: &P2pEngine,
    pending_sessions: &Arc<Mutex<HashMap<String, PendingInitiatedSession>>>,
    current_user_id: &Arc<Mutex<Option<String>>>,
    current_server_host: &Arc<Mutex<String>>,
    ui_tx: &futures_mpsc::UnboundedSender<UiEvent>,
) {
    match pkt {
        ServerPacket::AuthOk { user, stun_port } => {
            *current_user_id.lock().await = Some(user.id.clone());
            let host = current_server_host.lock().await.clone();
            if let Some(stun_addr) = resolve_stun_addr(&host, stun_port) {
                p2p.set_stun_server(Some(stun_addr)).await;
                let p2p_c = p2p.clone();
                tokio::spawn(async move {
                    let _ = p2p_c.discover_candidates().await;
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
        ServerPacket::MessageDelivered { message, .. } => {
            let _ = ui_tx.unbounded_send(UiEvent::MessageDelivered(message));
        }
        ServerPacket::P2pIncomingOffer {
            session_id,
            from_user_id,
            purpose,
            candidates,
            cert_sha256: _,
        } => {
            // Responder side: immediately discover STUN/LAN candidates, send P2pAnswer,
            // and start simultaneous UDP hole punching toward the initiator!
            let Some(ws_tx) = active_ws.as_ref().map(|w| w.out_tx.clone()) else {
                return;
            };
            let p2p_c = p2p.clone();
            let ui_c = ui_tx.clone();
            tokio::spawn(async move {
                let _ = ui_c.unbounded_send(UiEvent::PeerP2pStatusChanged {
                    peer_user_id: from_user_id.clone(),
                    status: PeerP2pStatus::Punching,
                });
                let my_cands = p2p_c.discover_candidates().await;
                let _ = ws_tx.send(ClientPacket::P2pAnswer {
                    session_id: session_id.clone(),
                    to_user_id: from_user_id.clone(),
                    candidates: my_cands,
                    cert_sha256: p2p_c.cert_sha256().to_string(),
                });

                match p2p_c
                    .punch_hole(&session_id, &candidates, Duration::from_secs(4))
                    .await
                {
                    Ok(punched) => {
                        let _ = ui_c.unbounded_send(UiEvent::PeerP2pStatusChanged {
                            peer_user_id: from_user_id,
                            status: PeerP2pStatus::DirectReady {
                                peer_addr: punched.peer_addr,
                                rtt_ms: punched.rtt_ms,
                            },
                        });
                    }
                    Err(reason) => {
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
                PendingInitiatedSession::Probe { peer_user_id } => {
                    tokio::spawn(async move {
                        match p2p_c
                            .probe_direct_connectivity(
                                session_id,
                                peer_user_id.clone(),
                                candidates,
                                cert_sha256,
                                Duration::from_secs(4),
                            )
                            .await
                        {
                            Ok(punched) => {
                                let _ = ui_c.unbounded_send(UiEvent::SystemNotice {
                                    peer_user_id,
                                    text: format!(
                                        "P2P 自动打洞探测成功！已建立 QUIC 直连（{}，RTT {}ms），可直接高速互传文件。",
                                        punched.peer_addr, punched.rtt_ms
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
                    file_path,
                    file_name,
                    file_size,
                    file_sha256,
                } => {
                    let _ = from_user_id;
                    tokio::spawn(async move {
                        p2p_c
                            .send_file_direct(
                                session_id,
                                transfer_id,
                                my_uid,
                                peer_user_id,
                                candidates,
                                cert_sha256,
                                file_path,
                                file_name,
                                file_size,
                                file_sha256,
                                Duration::from_secs(4),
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

fn handle_p2p_event(ev: P2pEvent, ui_tx: &futures_mpsc::UnboundedSender<UiEvent>) {
    match ev {
        P2pEvent::StunUpdated {
            reflexive_addr,
            local_addr,
        } => {
            let _ = ui_tx.unbounded_send(UiEvent::StunUpdated {
                local_addr,
                reflexive_addr,
            });
        }
        P2pEvent::DirectLinkEstablished {
            peer_user_id,
            peer_addr,
            rtt_ms,
            ..
        } => {
            let _ = ui_tx.unbounded_send(UiEvent::PeerP2pStatusChanged {
                peer_user_id,
                status: PeerP2pStatus::DirectReady { peer_addr, rtt_ms },
            });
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
        P2pEvent::TransferFailed {
            transfer_id,
            peer_user_id,
            reason,
        } => {
            let _ = ui_tx.unbounded_send(UiEvent::PeerP2pStatusChanged {
                peer_user_id: peer_user_id.clone(),
                status: PeerP2pStatus::Unreachable {
                    reason: reason.clone(),
                },
            });
            let _ = ui_tx.unbounded_send(UiEvent::FileTransferStatusUpdated {
                peer_user_id: peer_user_id.clone(),
                transfer_id,
                status: FileTransferStatus::FailedDirectUnavailable {
                    reason: reason.clone(),
                },
            });
            let _ = ui_tx.unbounded_send(UiEvent::SystemNotice {
                peer_user_id,
                text: format!(
                    "P2P 自动打洞失败（{}），无法直接传输文件。当前仅支持通过服务器发送普通文字消息。",
                    reason
                ),
                is_warning: true,
            });
        }
    }
}

fn spawn_signaling_timeout(
    pending: Arc<Mutex<HashMap<String, PendingInitiatedSession>>>,
    ui_tx: futures_mpsc::UnboundedSender<UiEvent>,
    session_id: String,
    peer_user_id: String,
    transfer_id: Option<String>,
) {
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(6)).await;
        if pending.lock().await.remove(&session_id).is_some() {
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
    Packet(ServerPacket),
    Closed(String),
}

async fn connect_ws(
    url: &str,
    in_tx: tokio_mpsc::UnboundedSender<WsIncoming>,
) -> anyhow::Result<ActiveWs> {
    let (stream, _) = tokio_tungstenite::connect_async(url).await?;
    let (mut sink, mut source) = stream.split();
    let (out_tx, mut out_rx) = tokio_mpsc::unbounded_channel::<ClientPacket>();

    let writer_task = tokio::spawn(async move {
        while let Some(pkt) = out_rx.recv().await {
            if let Ok(json) = serde_json::to_string(&pkt) {
                if sink.send(Message::Text(json.into())).await.is_err() {
                    break;
                }
            }
        }
    });

    let reader_task = tokio::spawn(async move {
        while let Some(item) = source.next().await {
            match item {
                Ok(Message::Text(text)) => {
                    if let Ok(pkt) = serde_json::from_str::<ServerPacket>(&text) {
                        let _ = in_tx.send(WsIncoming::Packet(pkt));
                    }
                }
                Ok(Message::Close(_)) => break,
                Err(e) => {
                    let _ = in_tx.send(WsIncoming::Closed(format!("与服务器连接断开: {e}")));
                    return;
                }
                _ => {}
            }
        }
        let _ = in_tx.send(WsIncoming::Closed("与服务器连接已断开".to_string()));
    });

    Ok(ActiveWs {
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

fn extract_host(ws_url: &str) -> String {
    let trimmed = ws_url
        .trim()
        .strip_prefix("ws://")
        .or_else(|| ws_url.trim().strip_prefix("wss://"))
        .unwrap_or(ws_url.trim());
    let authority = trimmed.split('/').next().unwrap_or("127.0.0.1");
    if let Some((host, _port)) = authority.rsplit_once(':') {
        host.trim_matches(|c| c == '[' || c == ']').to_string()
    } else {
        authority.to_string()
    }
}

fn resolve_stun_addr(host: &str, port: u16) -> Option<SocketAddr> {
    (host, port).to_socket_addrs().ok()?.next()
}
