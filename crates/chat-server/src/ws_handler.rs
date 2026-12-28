use crate::state::AppState;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::response::IntoResponse;
use chat_protocol::{ClientPacket, ServerPacket};
use futures_util::{SinkExt, StreamExt};
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::mpsc;

static NEXT_CONN_ID: AtomicU64 = AtomicU64::new(1);

pub async fn ws_upgrade(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_socket(socket, state))
}

async fn handle_socket(socket: WebSocket, state: AppState) {
    let conn_id = NEXT_CONN_ID.fetch_add(1, Ordering::Relaxed);
    let (mut ws_tx, mut ws_rx) = socket.split();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<ServerPacket>();

    let writer = tokio::spawn(async move {
        while let Some(pkt) = out_rx.recv().await {
            if let Ok(text) = serde_json::to_string(&pkt) {
                if ws_tx.send(Message::Text(text.into())).await.is_err() {
                    break;
                }
            }
        }
    });

    let mut authed_user_id: Option<String> = None;
    let mut shutdown_rx = state.shutdown_tx.subscribe();

    loop {
        let next_msg = tokio::select! {
            _ = shutdown_rx.recv() => break,
            item = ws_rx.next() => item,
        };
        let Some(Ok(msg)) = next_msg else {
            break;
        };
        let text = match msg {
            Message::Text(t) => t.to_string(),
            Message::Close(_) => break,
            Message::Ping(_) | Message::Pong(_) => continue,
            Message::Binary(_) => continue,
        };

        let pkt: ClientPacket = match serde_json::from_str(&text) {
            Ok(p) => p,
            Err(e) => {
                let _ = out_tx.send(ServerPacket::Error {
                    message: format!("协议解析错误: {e}"),
                });
                continue;
            }
        };

        match pkt {
            ClientPacket::Ping => {
                let _ = out_tx.send(ServerPacket::Pong);
            }
            ClientPacket::Register {
                username,
                nickname,
                password,
            } => match state.db.register_user(&username, &nickname, &password) {
                Ok(user) => {
                    finish_login(&state, &out_tx, conn_id, &mut authed_user_id, user).await;
                }
                Err(e) => {
                    let _ = out_tx.send(ServerPacket::AuthError {
                        message: e.to_string(),
                    });
                }
            },
            ClientPacket::Login { username, password } => {
                match state.db.authenticate_user(&username, &password) {
                    Ok(user) => {
                        finish_login(&state, &out_tx, conn_id, &mut authed_user_id, user).await;
                    }
                    Err(e) => {
                        let _ = out_tx.send(ServerPacket::AuthError {
                            message: e.to_string(),
                        });
                    }
                }
            }
            other => {
                let Some(uid) = authed_user_id.as_deref() else {
                    let _ = out_tx.send(ServerPacket::AuthError {
                        message: "请先登录".to_string(),
                    });
                    continue;
                };
                handle_authed_packet(&state, uid, &out_tx, other).await;
            }
        }
    }

    if let Some(uid) = authed_user_id {
        if state.unregister_online(&uid, conn_id).await {
            state.broadcast_presence(&uid, false).await;
        }
    }
    writer.abort();
}

async fn finish_login(
    state: &AppState,
    out_tx: &mpsc::UnboundedSender<ServerPacket>,
    conn_id: u64,
    authed_user_id: &mut Option<String>,
    user: chat_protocol::UserProfile,
) {
    if let Some(prev) = authed_user_id.take() {
        if state.unregister_online(&prev, conn_id).await {
            state.broadcast_presence(&prev, false).await;
        }
    }

    let uid = user.id.clone();
    state
        .register_online(uid.clone(), conn_id, out_tx.clone())
        .await;
    *authed_user_id = Some(uid.clone());

    let _ = out_tx.send(ServerPacket::AuthOk {
        user,
        stun_port: state.stun_port,
        stun_alt_port: state.stun_alt_port,
    });
    send_full_state(state, &uid, out_tx).await;
    state.broadcast_presence(&uid, true).await;
}

async fn send_full_state(
    state: &AppState,
    user_id: &str,
    out_tx: &mpsc::UnboundedSender<ServerPacket>,
) {
    let online = state.online_user_ids().await;
    let Ok(Some(me)) = state.db.get_user_profile(user_id, &online) else {
        return;
    };
    let friends = state.db.list_friends(user_id, &online).unwrap_or_default();
    let friend_requests = state
        .db
        .list_friend_requests(user_id, &online)
        .unwrap_or_default();
    let conversations = state
        .db
        .list_conversations(user_id, &online)
        .unwrap_or_default();

    let _ = out_tx.send(ServerPacket::StateSynced {
        me,
        friends,
        friend_requests,
        conversations,
    });
}

async fn handle_authed_packet(
    state: &AppState,
    uid: &str,
    out_tx: &mpsc::UnboundedSender<ServerPacket>,
    pkt: ClientPacket,
) {
    match pkt {
        ClientPacket::SyncState => {
            send_full_state(state, uid, out_tx).await;
        }
        ClientPacket::SearchUsers { query } => {
            let online = state.online_user_ids().await;
            match state.db.search_users(uid, &query, &online) {
                Ok(users) => {
                    let _ = out_tx.send(ServerPacket::SearchResults { query, users });
                }
                Err(e) => {
                    let _ = out_tx.send(ServerPacket::Error {
                        message: format!("搜索失败: {e}"),
                    });
                }
            }
        }
        ClientPacket::SendFriendRequest {
            to_user_id,
            greeting,
        } => {
            let online = state.online_user_ids().await;
            match state
                .db
                .create_friend_request(uid, &to_user_id, &greeting, &online)
            {
                Ok((req, None)) => {
                    let _ = out_tx.send(ServerPacket::FriendRequestCreated {
                        request: req.clone(),
                    });
                    state
                        .send_to_user(&to_user_id, ServerPacket::FriendRequestCreated { request: req })
                        .await;
                }
                Ok((req, Some((friend_for_sender, friend_for_target, welcome)))) => {
                    let _ = out_tx.send(ServerPacket::FriendRequestUpdated {
                        request: req.clone(),
                        new_friend: Some(friend_for_sender),
                    });
                    let _ = out_tx.send(ServerPacket::MessageDelivered {
                        client_msg_id: None,
                        message: welcome.clone(),
                    });
                    state
                        .send_to_user(
                            &to_user_id,
                            ServerPacket::FriendRequestUpdated {
                                request: req,
                                new_friend: Some(friend_for_target),
                            },
                        )
                        .await;
                    state
                        .send_to_user(
                            &to_user_id,
                            ServerPacket::MessageDelivered {
                                client_msg_id: None,
                                message: welcome,
                            },
                        )
                        .await;
                }
                Err(e) => {
                    let _ = out_tx.send(ServerPacket::Error {
                        message: e.to_string(),
                    });
                }
            }
        }
        ClientPacket::RespondFriendRequest { request_id, accept } => {
            let online = state.online_user_ids().await;
            match state
                .db
                .respond_friend_request(uid, &request_id, accept, &online)
            {
                Ok((req, extra)) => {
                    let from_id = req.from_user.id.clone();
                    match extra {
                        Some((friend_for_from, friend_for_responder, welcome)) => {
                            let _ = out_tx.send(ServerPacket::FriendRequestUpdated {
                                request: req.clone(),
                                new_friend: Some(friend_for_responder),
                            });
                            let _ = out_tx.send(ServerPacket::MessageDelivered {
                                client_msg_id: None,
                                message: welcome.clone(),
                            });
                            state
                                .send_to_user(
                                    &from_id,
                                    ServerPacket::FriendRequestUpdated {
                                        request: req,
                                        new_friend: Some(friend_for_from),
                                    },
                                )
                                .await;
                            state
                                .send_to_user(
                                    &from_id,
                                    ServerPacket::MessageDelivered {
                                        client_msg_id: None,
                                        message: welcome,
                                    },
                                )
                                .await;
                        }
                        None => {
                            let _ = out_tx.send(ServerPacket::FriendRequestUpdated {
                                request: req.clone(),
                                new_friend: None,
                            });
                            state
                                .send_to_user(
                                    &from_id,
                                    ServerPacket::FriendRequestUpdated {
                                        request: req,
                                        new_friend: None,
                                    },
                                )
                                .await;
                        }
                    }
                }
                Err(e) => {
                    let _ = out_tx.send(ServerPacket::Error {
                        message: e.to_string(),
                    });
                }
            }
        }
        ClientPacket::LoadHistory {
            peer_user_id,
            limit,
        } => {
            let _ = state.db.mark_messages_read(uid, &peer_user_id);
            match state.db.load_history(uid, &peer_user_id, limit) {
                Ok(messages) => {
                    let _ = out_tx.send(ServerPacket::HistoryLoaded {
                        peer_user_id,
                        messages,
                    });
                }
                Err(e) => {
                    let _ = out_tx.send(ServerPacket::Error {
                        message: format!("加载聊天记录失败: {e}"),
                    });
                }
            }
        }
        ClientPacket::MarkRead { peer_user_id } => {
            let _ = state.db.mark_messages_read(uid, &peer_user_id);
        }
        ClientPacket::SendTextMessage {
            client_msg_id,
            to_user_id,
            content,
        } => {
            let trimmed = content.trim();
            if trimmed.is_empty() {
                return;
            }
            if !state.db.are_friends(uid, &to_user_id).unwrap_or(false) {
                let _ = out_tx.send(ServerPacket::Error {
                    message: "你们还不是好友，请先通过好友验证".to_string(),
                });
                return;
            }
            match state.db.insert_message(uid, &to_user_id, trimmed) {
                Ok(message) => {
                    let _ = out_tx.send(ServerPacket::MessageDelivered {
                        client_msg_id: Some(client_msg_id),
                        message: message.clone(),
                    });
                    state
                        .send_to_user(
                            &to_user_id,
                            ServerPacket::MessageDelivered {
                                client_msg_id: None,
                                message,
                            },
                        )
                        .await;
                }
                Err(e) => {
                    let _ = out_tx.send(ServerPacket::Error {
                        message: format!("消息发送失败: {e}"),
                    });
                }
            }
        }
        ClientPacket::P2pOffer {
            session_id,
            to_user_id,
            purpose,
            candidates,
            cert_sha256,
            nat_type,
        } => {
            if !state.db.are_friends(uid, &to_user_id).unwrap_or(false) {
                let _ = out_tx.send(ServerPacket::P2pSignalingFailed {
                    session_id,
                    peer_user_id: to_user_id,
                    reason: "非好友关系无法发起 P2P 直连".to_string(),
                });
                return;
            }
            if !state.is_online(&to_user_id).await {
                let _ = out_tx.send(ServerPacket::P2pSignalingFailed {
                    session_id,
                    peer_user_id: to_user_id,
                    reason: "对方当前不在线，无法建立 P2P 直连传输文件。您可以先通过服务器发送普通文字消息。".to_string(),
                });
                return;
            }
            let delivered = state
                .send_to_user(
                    &to_user_id,
                    ServerPacket::P2pIncomingOffer {
                        session_id: session_id.clone(),
                        from_user_id: uid.to_string(),
                        purpose,
                        candidates,
                        cert_sha256,
                        nat_type,
                    },
                )
                .await;
            if !delivered {
                let _ = out_tx.send(ServerPacket::P2pSignalingFailed {
                    session_id,
                    peer_user_id: to_user_id,
                    reason: "对方连接已断开，无法建立 P2P 直连".to_string(),
                });
            }
        }
        ClientPacket::P2pAnswer {
            session_id,
            to_user_id,
            candidates,
            cert_sha256,
            nat_type,
        } => {
            let delivered = state
                .send_to_user(
                    &to_user_id,
                    ServerPacket::P2pPeerAnswer {
                        session_id: session_id.clone(),
                        from_user_id: uid.to_string(),
                        candidates,
                        cert_sha256,
                        nat_type,
                    },
                )
                .await;
            if !delivered {
                let _ = out_tx.send(ServerPacket::P2pSignalingFailed {
                    session_id,
                    peer_user_id: to_user_id,
                    reason: "发起方已离线".to_string(),
                });
            }
        }
        ClientPacket::P2pAbort {
            session_id,
            to_user_id,
            reason,
        } => {
            state
                .send_to_user(
                    &to_user_id,
                    ServerPacket::P2pSignalingFailed {
                        session_id,
                        peer_user_id: uid.to_string(),
                        reason,
                    },
                )
                .await;
        }
        ClientPacket::Register { .. } | ClientPacket::Login { .. } | ClientPacket::Ping => {}
    }
}
