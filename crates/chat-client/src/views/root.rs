use crate::app_state::{
    ActiveTab, AuthMode, ClientState, FileTransferStatus, PeerP2pStatus,
};
use crate::backend::{BackendCommand, BackendHandle, UiEvent};
use crate::theme::colors;
use crate::views::{chat_panel, contacts_panel, list_panel, login, sidebar};
use futures_util::StreamExt;
use gpui_kit::component::input::{InputEvent, InputState, TextareaState};
use gpui_kit::*;
use std::path::PathBuf;

#[derive(Clone)]
pub struct LaunchConfig {
    pub server_url: String,
    pub downloads_dir: PathBuf,
    pub prefill_username: Option<String>,
}

pub struct ChatApp {
    pub state: ClientState,
    pub backend: BackendHandle,

    // Login / register form inputs
    pub server_input: Entity<InputState>,
    pub username_input: Entity<InputState>,
    pub nickname_input: Entity<InputState>,
    pub password_input: Entity<InputState>,

    // Main app inputs
    pub filter_input: Entity<InputState>,
    pub friend_search_input: Entity<InputState>,
    pub friend_greeting_input: Entity<InputState>,
    pub chat_composer: Entity<TextareaState>,

    // Scroll handles for smooth WeChat scrolling
    pub list_scroll: ScrollHandle,
    pub chat_scroll: ScrollHandle,
    pub contacts_scroll: ScrollHandle,

    _subscriptions: Vec<Subscription>,
}

impl ChatApp {
    pub fn new(config: LaunchConfig, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let (backend, mut ui_rx) = BackendHandle::spawn(config.downloads_dir.clone());

        let server_input = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value(config.server_url.clone())
                .placeholder("例如 127.0.0.1:9000（加密二进制 TCP）")
        });
        let username_input = cx.new(|cx| {
            let mut s = InputState::new(window, cx).placeholder("请输入微信号 / 用户名（英文或数字）");
            if let Some(u) = config.prefill_username.as_deref() {
                s = s.default_value(u.to_string());
            }
            s
        });
        let nickname_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("请输入显示昵称（如：张三）")
        });
        let password_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("请输入密码（至少 4 位）")
                .masked(true)
        });

        let filter_input = cx.new(|cx| InputState::new(window, cx).placeholder("搜索会话或联系人"));
        let friend_search_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("输入微信号或昵称查找用户（留空搜全部）")
        });
        let friend_greeting_input = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value("你好，我想加你为好友")
                .placeholder("验证附言")
        });
        let chat_composer = cx.new(|cx| {
            TextareaState::new(window, cx)
                .placeholder("输入聊天消息，按 Enter 发送（普通文字走服务器，大文件请点击上方回形针走 P2P 直连）")
                .submit_on_enter(true)
                .soft_wrap(true)
                .rows(3)
        });

        let mut subscriptions = Vec::new();

        // Enter in chat composer sends text message via server.
        subscriptions.push(cx.subscribe_in(
            &chat_composer,
            window,
            |this, _, event: &InputEvent, window, cx| {
                if let InputEvent::PressEnter { shift: false, .. } = event {
                    this.send_current_text(window, cx);
                }
            },
        ));

        // Enter in password field submits login / register.
        subscriptions.push(cx.subscribe_in(
            &password_input,
            window,
            |this, _, event: &InputEvent, window, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    this.submit_auth(window, cx);
                }
            },
        ));

        // Enter in friend search submits search.
        subscriptions.push(cx.subscribe_in(
            &friend_search_input,
            window,
            |this, _, event: &InputEvent, _window, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    this.trigger_user_search(cx);
                }
            },
        ));

        // Re-render filter list as user types in middle search box.
        subscriptions.push(cx.subscribe_in(
            &filter_input,
            window,
            |_this, _, event: &InputEvent, _window, cx| {
                if matches!(event, InputEvent::Change) {
                    cx.notify();
                }
            },
        ));

        // Bridge background Tokio UiEvents into GPUI foreground state reactively.
        cx.spawn(async move |this, cx| {
            while let Some(ev) = ui_rx.next().await {
                let ok = this.update(cx, |app, cx| {
                    app.apply_ui_event(ev, cx);
                });
                if ok.is_err() {
                    break;
                }
            }
        })
        .detach();

        Self {
            state: ClientState::default(),
            backend,
            server_input,
            username_input,
            nickname_input,
            password_input,
            filter_input,
            friend_search_input,
            friend_greeting_input,
            chat_composer,
            list_scroll: ScrollHandle::new(),
            chat_scroll: ScrollHandle::new(),
            contacts_scroll: ScrollHandle::new(),
            _subscriptions: subscriptions,
        }
    }

    pub fn submit_auth(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        if self.state.auth_busy {
            return;
        }
        let server_url = self.server_input.read(cx).value().trim().to_string();
        let username = self.username_input.read(cx).value().trim().to_string();
        let nickname = self.nickname_input.read(cx).value().trim().to_string();
        let password = self.password_input.read(cx).value().to_string();

        if server_url.is_empty() {
            self.state.auth_error = Some("请填写服务器地址".to_string());
            cx.notify();
            return;
        }
        if username.is_empty() || password.is_empty() {
            self.state.auth_error = Some("请输入微信号和密码".to_string());
            cx.notify();
            return;
        }

        self.state.auth_busy = true;
        self.state.auth_error = None;

        match self.state.auth_mode {
            AuthMode::Login => {
                self.backend.send(BackendCommand::Login {
                    server_url,
                    username,
                    password,
                });
            }
            AuthMode::Register => {
                let nick = if nickname.is_empty() {
                    username.clone()
                } else {
                    nickname
                };
                self.backend.send(BackendCommand::Register {
                    server_url,
                    username,
                    nickname: nick,
                    password,
                });
            }
        }
        cx.notify();
    }

    pub fn logout(&mut self, cx: &mut Context<Self>) {
        self.backend.send(BackendCommand::Disconnect);
        self.state.reset_on_logout();
        cx.notify();
    }

    pub fn open_chat_with(&mut self, peer_id: String, cx: &mut Context<Self>) {
        self.state.active_tab = ActiveTab::Chats;
        self.state.selected_chat_peer_id = Some(peer_id.clone());
        if let Some(conv) = self
            .state
            .conversations
            .iter_mut()
            .find(|c| c.peer.id == peer_id)
        {
            conv.unread_count = 0;
        }
        self.backend.send(BackendCommand::MarkRead {
            peer_user_id: peer_id.clone(),
        });
        self.backend.send(BackendCommand::LoadHistory {
            peer_user_id: peer_id,
        });
        self.chat_scroll.scroll_to_bottom();
        cx.notify();
    }

    pub fn send_current_text(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(peer_id) = self.state.selected_chat_peer_id.clone() else {
            return;
        };
        let content = self.chat_composer.read(cx).value().trim().to_string();
        if content.is_empty() {
            return;
        }
        self.chat_composer.update(cx, |input, cx| {
            input.set_value("", window, cx);
        });
        self.backend.send(BackendCommand::SendTextMessage {
            to_user_id: peer_id,
            content,
        });
        self.chat_scroll.scroll_to_bottom();
        cx.notify();
    }

    pub fn pick_and_send_file(&mut self, cx: &mut Context<Self>) {
        let Some(peer_id) = self.state.selected_chat_peer_id.clone() else {
            return;
        };
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("选择要通过 P2P 直连发送的文件".into()),
        });
        let backend = self.backend.clone();
        cx.spawn(async move |this, cx| {
            if let Ok(Ok(Some(paths))) = rx.await {
                if let Some(file_path) = paths.into_iter().next() {
                    backend.send(BackendCommand::SendFile {
                        peer_user_id: peer_id,
                        file_path,
                    });
                    let _ = this.update(cx, |app, cx| {
                        app.chat_scroll.scroll_to_bottom();
                        cx.notify();
                    });
                }
            }
        })
        .detach();
    }

    pub fn probe_current_peer_p2p(&mut self, cx: &mut Context<Self>) {
        let Some(peer_id) = self.state.selected_chat_peer_id.clone() else {
            return;
        };
        if matches!(
            self.state.p2p_status_by_peer.get(&peer_id),
            Some(PeerP2pStatus::Punching(_))
        ) {
            return;
        }
        self.state.p2p_status_by_peer.insert(
            peer_id.clone(),
            PeerP2pStatus::Punching("正在准备 P2P 连通性探测...".to_string()),
        );
        self.backend.send(BackendCommand::ProbeP2p {
            peer_user_id: peer_id,
        });
        cx.notify();
    }

    pub fn toggle_simulate_nat_block(&mut self, cx: &mut Context<Self>) {
        let next = !self.state.simulate_nat_block;
        self.state.simulate_nat_block = next;
        self.backend
            .send(BackendCommand::SetSimulateNatBlock { blocked: next });
        cx.notify();
    }

    pub fn trigger_user_search(&mut self, cx: &mut Context<Self>) {
        let query = self.friend_search_input.read(cx).value().trim().to_string();
        self.state.search_executed = true;
        self.backend.send(BackendCommand::SearchUsers { query });
        cx.notify();
    }

    pub fn send_friend_request(&mut self, to_user_id: String, cx: &mut Context<Self>) {
        let greeting = self
            .friend_greeting_input
            .read(cx)
            .value()
            .trim()
            .to_string();
        self.backend.send(BackendCommand::SendFriendRequest {
            to_user_id,
            greeting,
        });
        self.state.toast = Some(("已发送好友验证请求".to_string(), false));
        cx.notify();
    }

    pub fn respond_friend_request(
        &mut self,
        request_id: String,
        accept: bool,
        cx: &mut Context<Self>,
    ) {
        self.backend
            .send(BackendCommand::RespondFriendRequest { request_id, accept });
        cx.notify();
    }

    pub fn respond_incoming_file(
        &mut self,
        transfer_id: String,
        accept: bool,
        cx: &mut Context<Self>,
    ) {
        self.backend
            .send(BackendCommand::RespondIncomingFile { transfer_id, accept });
        cx.notify();
    }

    pub fn reconnect_now(&mut self, cx: &mut Context<Self>) {
        self.backend.send(BackendCommand::ReconnectNow);
        cx.notify();
    }

    fn apply_ui_event(&mut self, ev: UiEvent, cx: &mut Context<Self>) {
        match ev {
            UiEvent::AuthOk { user } => {
                let was_reconnecting = self.state.reconnecting;
                self.state.auth_busy = false;
                self.state.auth_error = None;
                self.state.connected = true;
                self.state.reconnecting = false;
                self.state.reconnect_attempt = 0;
                self.state.me = Some(user);
                if was_reconnecting {
                    self.state.toast = Some((
                        "已自动重新连接服务器，消息与好友状态已同步".to_string(),
                        false,
                    ));
                }
            }
            UiEvent::AuthError(msg) => {
                self.state.auth_busy = false;
                self.state.reconnecting = false;
                self.state.connected = false;
                if self.state.me.is_some() {
                    self.state.toast = Some((format!("自动重连认证失败: {msg}，请重新登录"), true));
                } else {
                    self.state.auth_error = Some(msg);
                }
            }
            UiEvent::Disconnected(reason) => {
                if self.state.me.is_some() {
                    self.state.toast = Some((reason, true));
                    self.state.connected = false;
                    self.state.reconnecting = false;
                } else {
                    self.state.auth_busy = false;
                    self.state.auth_error = Some(reason);
                }
            }
            UiEvent::Reconnecting {
                attempt,
                delay_secs,
            } => {
                self.state.connected = false;
                self.state.reconnecting = true;
                self.state.reconnect_attempt = attempt;
                self.state.reconnect_delay_secs = delay_secs;
                for st in self.state.p2p_status_by_peer.values_mut() {
                    if matches!(st, PeerP2pStatus::Punching(_)) {
                        *st = PeerP2pStatus::Unknown;
                    }
                }
            }
            UiEvent::Toast { message, is_error } => {
                self.state.toast = Some((message, is_error));
            }
            UiEvent::StateSynced {
                me,
                friends,
                friend_requests,
                conversations,
            } => {
                self.state.me = Some(me);
                self.state.friends = friends;
                self.state.friend_requests = friend_requests;
                self.state.conversations = conversations;
                if let Some(pid) = self.state.selected_chat_peer_id.clone() {
                    // Reload active chat history on reconnect so missed messages appear immediately.
                    self.backend
                        .send(BackendCommand::LoadHistory { peer_user_id: pid });
                } else if let Some(first) = self.state.conversations.first() {
                    let pid = first.peer.id.clone();
                    self.state.selected_chat_peer_id = Some(pid.clone());
                    self.backend
                        .send(BackendCommand::LoadHistory { peer_user_id: pid });
                }
            }
            UiEvent::SearchResults { users } => {
                self.state.search_results = users;
            }
            UiEvent::FriendRequestCreated(req) => {
                self.state.friend_requests.retain(|r| r.id != req.id);
                let is_incoming = self
                    .state
                    .me
                    .as_ref()
                    .is_some_and(|me| req.to_user.id == me.id);
                if is_incoming {
                    self.state.toast = Some((
                        format!("收到来自 {} 的好友请求", req.from_user.nickname),
                        false,
                    ));
                }
                self.state.friend_requests.insert(0, req);
            }
            UiEvent::FriendRequestUpdated {
                request,
                new_friend,
            } => {
                if let Some(existing) = self
                    .state
                    .friend_requests
                    .iter_mut()
                    .find(|r| r.id == request.id)
                {
                    *existing = request;
                } else {
                    self.state.friend_requests.insert(0, request);
                }
                if let Some(friend) = new_friend {
                    if !self
                        .state
                        .friends
                        .iter()
                        .any(|f| f.user.id == friend.user.id)
                    {
                        self.state.toast = Some((
                            format!("已与 {} 成为好友，现在可以聊天或 P2P 传文件", friend.user.nickname),
                            false,
                        ));
                        self.state.friends.push(friend.clone());
                    }
                    self.state.upsert_conversation_preview(
                        friend.user,
                        "我们已经是好友了，现在可以开始聊天了。".to_string(),
                        chrono::Utc::now().timestamp_millis(),
                        false,
                    );
                }
            }
            UiEvent::PresenceChanged { user_id, online } => {
                for f in &mut self.state.friends {
                    if f.user.id == user_id {
                        f.user.online = online;
                    }
                }
                for c in &mut self.state.conversations {
                    if c.peer.id == user_id {
                        c.peer.online = online;
                    }
                }
                if !online {
                    self.state
                        .p2p_status_by_peer
                        .insert(user_id, PeerP2pStatus::Unknown);
                }
            }
            UiEvent::HistoryLoaded {
                peer_user_id,
                messages,
            } => {
                let is_viewing = self.state.active_tab == ActiveTab::Chats
                    && self.state.selected_chat_peer_id.as_deref() == Some(peer_user_id.as_str());
                self.state.messages_by_peer.insert(peer_user_id, messages);
                if is_viewing {
                    self.chat_scroll.scroll_to_bottom();
                }
            }
            UiEvent::MessageDelivered(msg) => {
                let Some(me_id) = self.state.me.as_ref().map(|m| m.id.clone()) else {
                    return;
                };
                let peer_id = if msg.from_user_id == me_id {
                    msg.to_user_id.clone()
                } else {
                    msg.from_user_id.clone()
                };
                let list = self.state.messages_by_peer.entry(peer_id.clone()).or_default();
                if !list.iter().any(|m| m.id == msg.id) {
                    list.push(msg.clone());
                }

                let is_viewing = self.state.active_tab == ActiveTab::Chats
                    && self.state.selected_chat_peer_id.as_deref() == Some(peer_id.as_str());
                let inc_unread = msg.from_user_id != me_id && !is_viewing;
                if is_viewing && msg.from_user_id != me_id {
                    self.backend.send(BackendCommand::MarkRead {
                        peer_user_id: peer_id.clone(),
                    });
                }

                if let Some(peer_profile) = self.state.find_peer(&peer_id).cloned() {
                    self.state.upsert_conversation_preview(
                        peer_profile,
                        msg.content.clone(),
                        msg.created_at_ms,
                        inc_unread,
                    );
                }
                if is_viewing {
                    self.chat_scroll.scroll_to_bottom();
                }
            }
            UiEvent::StunUpdated {
                local_addr,
                reflexive_addr,
                nat_type,
            } => {
                self.state.local_udp_addr = Some(local_addr);
                if reflexive_addr.is_some() {
                    self.state.reflexive_addr = reflexive_addr;
                }
                if nat_type != chat_protocol::NatType::Unknown {
                    self.state.local_nat_type = nat_type;
                }
            }
            UiEvent::PeerP2pStatusChanged {
                peer_user_id,
                status,
            } => {
                match &status {
                    PeerP2pStatus::Punching(stage) => {
                        if let Some(list) = self.state.transfers_by_peer.get_mut(&peer_user_id) {
                            for item in list.iter_mut() {
                                if matches!(item.status, FileTransferStatus::Punching(_)) {
                                    item.status = FileTransferStatus::Punching(stage.clone());
                                }
                            }
                        }
                    }
                    PeerP2pStatus::DirectReady { peer_addr, .. } => {
                        if let Some(list) = self.state.transfers_by_peer.get_mut(&peer_user_id) {
                            for item in list.iter_mut() {
                                if matches!(item.status, FileTransferStatus::Punching(_)) {
                                    item.status = FileTransferStatus::WaitingAccept {
                                        peer_addr: *peer_addr,
                                    };
                                }
                            }
                        }
                    }
                    _ => {}
                }
                self.state
                    .p2p_status_by_peer
                    .insert(peer_user_id, status);
            }
            UiEvent::FileTransferUpserted(item) => {
                let peer_id = item.peer_user_id.clone();
                let is_incoming = item.direction == crate::app_state::TransferDirection::Incoming;
                let file_name = item.file_name.clone();
                let preview = format!("[P2P文件] {}", item.file_name);
                let ts = item.created_at_ms;
                let list = self.state.transfers_by_peer.entry(peer_id.clone()).or_default();
                if let Some(existing) = list.iter_mut().find(|f| f.transfer_id == item.transfer_id) {
                    *existing = item;
                } else {
                    list.push(item);
                }
                let is_viewing = self.state.active_tab == ActiveTab::Chats
                    && self.state.selected_chat_peer_id.as_deref() == Some(peer_id.as_str());
                if let Some(peer) = self.state.find_peer(&peer_id).cloned() {
                    if is_incoming && !is_viewing {
                        self.state.toast = Some((
                            format!("⚡ {} 通过 P2P 直连发来文件「{}」", peer.nickname, file_name),
                            false,
                        ));
                    }
                    self.state
                        .upsert_conversation_preview(peer, preview, ts, !is_viewing);
                }
                if is_viewing {
                    self.chat_scroll.scroll_to_bottom();
                }
            }
            UiEvent::FileTransferStatusUpdated {
                peer_user_id,
                transfer_id,
                status,
            } => {
                if let Some(list) = self.state.transfers_by_peer.get_mut(&peer_user_id) {
                    if let Some(item) = list.iter_mut().find(|f| f.transfer_id == transfer_id) {
                        item.status = status;
                    }
                }
            }
            UiEvent::SystemNotice {
                peer_user_id,
                text,
                is_warning,
            } => {
                let is_viewing = self.state.active_tab == ActiveTab::Chats
                    && self.state.selected_chat_peer_id.as_deref() == Some(peer_user_id.as_str());
                self.state.add_notice(&peer_user_id, text, is_warning);
                if is_viewing {
                    self.chat_scroll.scroll_to_bottom();
                }
            }
        }
        cx.notify();
    }
}

impl Render for ChatApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if self.state.me.is_none() {
            return login::render_login(self, window, cx).into_any_element();
        }

        let toast_banner = self.state.toast.clone().map(|(msg, is_err)| {
            let (bg, border, text_col) = if is_err {
                (colors::ERR_BG, 0xFFCCC7, colors::ERR_RED)
            } else {
                (colors::WECHAT_GREEN_SOFT, 0xB7EB8F, 0x137A3F)
            };
            div()
                .absolute()
                .top(px(12.0))
                .right(px(16.0))
                .flex()
                .items_center()
                .gap_2()
                .px_3()
                .py_2()
                .rounded(px(6.0))
                .bg(colors::c(bg))
                .border_1()
                .border_color(colors::c(border))
                .shadow_md()
                .max_w(px(440.0))
                .child(
                    div()
                        .text_xs()
                        .text_color(colors::c(text_col))
                        .child(msg),
                )
                .child(
                    div()
                        .id("dismiss-toast")
                        .cursor_pointer()
                        .text_xs()
                        .text_color(colors::c(text_col))
                        .px_1()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.state.toast = None;
                            cx.notify();
                        }))
                        .child("✕"),
                )
        });

        let right_pane = match self.state.active_tab {
            ActiveTab::Chats => chat_panel::render_chat_panel(self, window, cx).into_any_element(),
            ActiveTab::Contacts => {
                contacts_panel::render_contacts_panel(self, window, cx).into_any_element()
            }
        };

        div()
            .relative()
            .flex()
            .flex_row()
            .size_full()
            .bg(colors::c(colors::CHAT_BG))
            .text_color(colors::c(colors::TEXT_PRIMARY))
            .child(sidebar::render_sidebar(self, cx))
            .child(list_panel::render_list_panel(self, cx))
            .child(right_pane)
            .children(toast_banner)
            .into_any_element()
    }
}
