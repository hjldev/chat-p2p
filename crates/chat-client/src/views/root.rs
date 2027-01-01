use crate::app_state::{
    ActiveTab, AlertTarget, AuthMode, ClientState, ContactsSubView, FileTransferStatus,
    IncomingAlert, PeerP2pStatus,
};
use crate::backend::{BackendCommand, BackendHandle, UiEvent};
use crate::config::ClientConfig;
use crate::notify;
use crate::theme::{colors, render_avatar};
use crate::views::{chat_panel, contacts_panel, list_panel, login, settings_modal, sidebar};
use chat_protocol::{ServerEndpoint, format_bytes};
use futures_util::StreamExt;
use gpui_kit::component::input::{InputEvent, InputState, TextareaState};
use gpui_kit::*;
use std::path::PathBuf;

#[derive(Clone)]
pub struct LaunchConfig {
    pub server_url: String,
    pub downloads_dir: PathBuf,
    pub prefill_username: Option<String>,
    pub window_title: String,
    pub config_path: PathBuf,
    pub saved_config: ClientConfig,
    pub allow_auto_login: bool,
}

pub struct ChatApp {
    pub state: ClientState,
    pub backend: BackendHandle,
    config_path: PathBuf,
    saved_config: ClientConfig,
    base_window_title: String,
    last_window_title: String,
    alert_seq: u64,
    toast_seq: u64,
    /// Password currently being submitted (persisted encrypted only after `AuthOk`).
    in_flight_password: Option<String>,
    /// Active logged-in session password (in memory only, used if user re-enables auto-login in Settings).
    active_password: Option<String>,

    // Login / register form inputs
    pub server_input: Entity<InputState>,
    pub username_input: Entity<InputState>,
    pub nickname_input: Entity<InputState>,
    pub password_input: Entity<InputState>,
    pub invite_code_input: Entity<InputState>,

    // Main app inputs
    pub filter_input: Entity<InputState>,
    pub friend_search_input: Entity<InputState>,
    pub friend_greeting_input: Entity<InputState>,
    pub chat_composer: Entity<TextareaState>,
    pub settings_server_input: Entity<InputState>,

    // Scroll handles for smooth WeChat scrolling
    pub list_scroll: ScrollHandle,
    pub chat_scroll: ScrollHandle,
    pub contacts_scroll: ScrollHandle,

    _subscriptions: Vec<Subscription>,
}

impl ChatApp {
    pub fn new(config: LaunchConfig, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let (backend, mut ui_rx) = BackendHandle::spawn(config.downloads_dir.clone());

        let auto_login_creds = if config.allow_auto_login && config.saved_config.auto_login {
            config
                .prefill_username
                .as_deref()
                .map(str::trim)
                .filter(|u| !u.is_empty())
                .and_then(|u| {
                    config
                        .saved_config
                        .load_saved_password(&config.config_path)
                        .map(|pw| (u.to_string(), pw))
                })
        } else {
            None
        };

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
            let mut s = InputState::new(window, cx)
                .placeholder("请输入密码（至少 4 位）")
                .masked(true);
            if let Some((_, ref pw)) = auto_login_creds {
                s = s.default_value(pw.clone());
            }
            s
        });
        let invite_code_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("选填：服务器开启邀请码时输入")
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
        let settings_server_input = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value(config.server_url.clone())
                .placeholder("例如 127.0.0.1:9000 或 域名:9000")
        });

        let mut subscriptions = Vec::new();

        // Enter in settings server input saves and immediately switches connection.
        subscriptions.push(cx.subscribe_in(
            &settings_server_input,
            window,
            |this, _, event: &InputEvent, window, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    this.apply_server_settings(true, window, cx);
                }
            },
        ));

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

        // Enter in password or invite code field submits login / register.
        subscriptions.push(cx.subscribe_in(
            &password_input,
            window,
            |this, _, event: &InputEvent, window, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    this.submit_auth(window, cx);
                }
            },
        ));
        subscriptions.push(cx.subscribe_in(
            &invite_code_input,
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

        // When user clicks back into the window, clear unread count for the currently open chat.
        subscriptions.push(cx.observe_window_activation(window, |this, window, cx| {
            if window.is_window_active() {
                this.mark_active_chat_read_if_needed(window, cx);
            }
        }));

        // Bridge background Tokio UiEvents into GPUI foreground state reactively (with Window access).
        cx.spawn_in(window, async move |this, cx| {
            while let Some(ev) = ui_rx.next().await {
                let ok = this.update_in(cx, |app, window, cx| {
                    app.apply_ui_event(ev, window, cx);
                });
                if ok.is_err() {
                    break;
                }
            }
        })
        .detach();

        let mut state = ClientState::default();
        state.current_server_addr = config.server_url.clone();
        state.recent_servers = config.saved_config.recent_servers.clone();
        state.auto_login = config.saved_config.auto_login;
        state.notifications_enabled = config.saved_config.notifications_enabled;
        state.notification_sound = config.saved_config.notification_sound;

        let mut in_flight_password = None;
        if let Some((username, password)) = auto_login_creds {
            state.auth_busy = true;
            state.auto_logging_in = true;
            in_flight_password = Some(password.clone());
            backend.send(BackendCommand::Login {
                server_url: config.server_url.clone(),
                username,
                password,
            });
        }

        Self {
            state,
            backend,
            config_path: config.config_path,
            saved_config: config.saved_config,
            base_window_title: config.window_title.clone(),
            last_window_title: config.window_title,
            alert_seq: 0,
            toast_seq: 0,
            in_flight_password,
            active_password: None,
            server_input,
            username_input,
            nickname_input,
            password_input,
            invite_code_input,
            filter_input,
            friend_search_input,
            friend_greeting_input,
            chat_composer,
            settings_server_input,
            list_scroll: ScrollHandle::new(),
            chat_scroll: ScrollHandle::new(),
            contacts_scroll: ScrollHandle::new(),
            _subscriptions: subscriptions,
        }
    }

    pub fn config_path_display(&self) -> String {
        self.config_path.display().to_string()
    }

    fn persist_server_addr(&mut self, addr: &str) {
        self.saved_config.record_server(addr);
        self.state.current_server_addr = self.saved_config.server_addr.clone();
        self.state.recent_servers = self.saved_config.recent_servers.clone();
        if let Err(e) = self.saved_config.save_to(&self.config_path) {
            tracing::warn!("保存客户端配置失败 ({}): {}", self.config_path.display(), e);
        }
    }

    pub fn select_login_recent_server(
        &mut self,
        addr: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.server_input.update(cx, |input, cx| {
            input.set_value(addr, window, cx);
        });
        self.state.auth_error = None;
        cx.notify();
    }

    pub fn open_settings_modal(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let current = self.state.current_server_addr.clone();
        self.settings_server_input.update(cx, |input, cx| {
            input.set_value(current, window, cx);
        });
        self.state.settings_error = None;
        self.state.settings_open = true;
        cx.notify();
    }

    pub fn close_settings_modal(&mut self, cx: &mut Context<Self>) {
        self.state.settings_open = false;
        self.state.settings_error = None;
        cx.notify();
    }

    pub fn fill_settings_server(
        &mut self,
        addr: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.settings_server_input.update(cx, |input, cx| {
            input.set_value(addr, window, cx);
        });
        self.state.settings_error = None;
        cx.notify();
    }

    pub fn remove_recent_server(&mut self, addr: &str, cx: &mut Context<Self>) {
        self.saved_config.remove_recent(addr);
        self.state.recent_servers = self.saved_config.recent_servers.clone();
        if let Err(e) = self.saved_config.save_to(&self.config_path) {
            tracing::warn!("保存客户端配置失败: {}", e);
        }
        cx.notify();
    }

    pub fn apply_server_settings(
        &mut self,
        reconnect_now: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let addr = self
            .settings_server_input
            .read(cx)
            .value()
            .trim()
            .to_string();
        if let Err(e) = ServerEndpoint::parse(&addr) {
            self.state.settings_error = Some(format!("服务器地址无效：{e}"));
            cx.notify();
            return;
        }

        self.persist_server_addr(&addr);
        self.server_input.update(cx, |input, cx| {
            input.set_value(addr.clone(), window, cx);
        });
        self.state.settings_open = false;
        self.state.settings_error = None;

        if reconnect_now {
            self.state.switching_server = true;
            self.state.connected = false;
            self.state.reconnecting = true;
            self.state.reconnect_attempt = 0;
            self.show_toast(format!("已保存，正在切换到服务器 {addr}..."), false, cx);
            self.backend.send(BackendCommand::SwitchServer {
                server_url: addr,
            });
        } else {
            self.show_toast(
                format!("已保存服务器地址：{addr}（下次重连或启动时生效）"),
                false,
                cx,
            );
        }
        cx.notify();
    }

    pub fn submit_auth(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        if self.state.auth_busy {
            return;
        }
        let server_url = self.server_input.read(cx).value().trim().to_string();
        let username = self.username_input.read(cx).value().trim().to_string();
        let nickname = self.nickname_input.read(cx).value().trim().to_string();
        let password = self.password_input.read(cx).value().to_string();
        let invite_code = self.invite_code_input.read(cx).value().trim().to_string();

        if server_url.is_empty() {
            self.state.auth_error = Some("请填写服务器地址".to_string());
            cx.notify();
            return;
        }
        if let Err(e) = ServerEndpoint::parse(&server_url) {
            self.state.auth_error = Some(format!("服务器地址无效：{e}"));
            cx.notify();
            return;
        }
        if username.is_empty() || password.is_empty() {
            self.state.auth_error = Some("请输入微信号和密码".to_string());
            cx.notify();
            return;
        }

        // Persist the chosen server address immediately so next launch remembers it automatically.
        self.persist_server_addr(&server_url);

        self.state.auth_busy = true;
        self.state.auto_logging_in = false;
        self.state.auth_error = None;
        self.in_flight_password = Some(password.clone());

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
                    invite_code,
                });
            }
        }
        cx.notify();
    }

    pub fn cancel_auto_login(&mut self, cx: &mut Context<Self>) {
        self.backend.send(BackendCommand::Disconnect);
        self.state.auth_busy = false;
        self.state.auto_logging_in = false;
        self.state.auth_error = None;
        self.in_flight_password = None;
        cx.notify();
    }

    pub fn toggle_auto_login(&mut self, cx: &mut Context<Self>) {
        let next = !self.state.auto_login;
        self.state.auto_login = next;
        self.saved_config.auto_login = next;

        if next {
            if let (Some(me), Some(pw)) = (
                self.state.me.as_ref().map(|u| u.username.clone()),
                self.active_password.clone(),
            ) {
                let _ = self
                    .saved_config
                    .save_credentials(&self.config_path, &me, &pw);
                let _ = self.saved_config.save_to(&self.config_path);
                self.show_toast("已开启自动登录，下次打开客户端将自动登录当前账号", false, cx);
            } else {
                let _ = self.saved_config.save_to(&self.config_path);
            }
        } else {
            self.saved_config.clear_saved_password();
            let _ = self.saved_config.save_to(&self.config_path);
            if self.state.me.is_some() {
                self.show_toast("已关闭自动登录，并清除本地已保存的登录凭据", false, cx);
            }
        }
        cx.notify();
    }

    pub fn logout(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.backend.send(BackendCommand::Disconnect);
        self.in_flight_password = None;
        self.active_password = None;
        self.saved_config.clear_saved_password();
        let _ = self.saved_config.save_to(&self.config_path);
        self.password_input.update(cx, |input, cx| {
            input.set_value("", window, cx);
        });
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
        if matches!(
            &self.state.incoming_alert,
            Some(a) if a.target == AlertTarget::ChatPeer(peer_id.clone())
        ) {
            self.state.incoming_alert = None;
        }
        cx.dismiss_system_notification(&format!("chat:{peer_id}"));
        self.backend.send(BackendCommand::MarkRead {
            peer_user_id: peer_id.clone(),
        });
        self.backend.send(BackendCommand::LoadHistory {
            peer_user_id: peer_id,
        });
        self.chat_scroll.scroll_to_bottom();
        cx.notify();
    }

    pub fn toggle_notifications_enabled(&mut self, cx: &mut Context<Self>) {
        let next = !self.state.notifications_enabled;
        self.state.notifications_enabled = next;
        self.saved_config.notifications_enabled = next;
        let _ = self.saved_config.save_to(&self.config_path);
        if !next {
            self.state.incoming_alert = None;
        }
        self.show_toast(
            if next {
                "已开启消息提醒（桌面通知、应用内悬浮提醒与任务栏提示）"
            } else {
                "已开启消息免打扰（仍保留未读红点与标题栏计数）"
            },
            false,
            cx,
        );
        cx.notify();
    }

    pub fn toggle_notification_sound(&mut self, cx: &mut Context<Self>) {
        let next = !self.state.notification_sound;
        self.state.notification_sound = next;
        self.saved_config.notification_sound = next;
        let _ = self.saved_config.save_to(&self.config_path);
        if next {
            notify::play_notification_sound();
        }
        cx.notify();
    }

    pub fn trigger_test_notification(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.state.notification_sound {
            notify::play_notification_sound();
        }
        if self.state.notifications_enabled {
            cx.show_system_notification(SystemNotification {
                tag: "test_notification".into(),
                title: "微连 ChatP2P 消息提醒测试".into(),
                body: "收到新消息、P2P 文件或好友申请时会通过此方式提醒你。".into(),
                actions: vec![],
            });
            self.show_in_app_alert(
                "微连消息提醒".to_string(),
                colors::WECHAT_GREEN,
                "测试提醒".to_string(),
                "通知与提示音工作正常，后台收到新消息时会自动弹出提醒。".to_string(),
                AlertTarget::None,
                cx,
            );
            window.request_attention();
        } else {
            self.show_toast("当前处于免打扰模式，请先开启消息提醒后再测试", true, cx);
        }
        cx.notify();
    }

    /// Show an auto-dismissing top-right toast banner (replaces any active toast and resets timer).
    pub fn show_toast(
        &mut self,
        message: impl Into<String>,
        is_error: bool,
        cx: &mut Context<Self>,
    ) {
        let duration_ms = if is_error { 5_000 } else { 4_000 };
        self.show_toast_for(message, is_error, duration_ms, cx);
    }

    pub fn show_toast_for(
        &mut self,
        message: impl Into<String>,
        is_error: bool,
        duration_ms: u64,
        cx: &mut Context<Self>,
    ) {
        self.toast_seq = self.toast_seq.wrapping_add(1);
        let seq = self.toast_seq;
        self.state.toast = Some((message.into(), is_error));
        cx.notify();

        cx.spawn(async move |this, cx| {
            cx.background_executor()
                .timer(std::time::Duration::from_millis(duration_ms))
                .await;
            let _ = this.update(cx, |app, cx| {
                if app.toast_seq == seq && app.state.toast.is_some() {
                    app.state.toast = None;
                    cx.notify();
                }
            });
        })
        .detach();
    }

    pub fn dismiss_toast(&mut self, cx: &mut Context<Self>) {
        self.toast_seq = self.toast_seq.wrapping_add(1);
        self.state.toast = None;
        cx.notify();
    }

    pub fn handle_system_notification_click(&mut self, tag: &str, cx: &mut Context<Self>) {
        if let Some(peer_id) = tag.strip_prefix("chat:") {
            self.open_chat_with(peer_id.to_string(), cx);
        } else if tag == "friend_requests" {
            self.state.active_tab = ActiveTab::Contacts;
            self.state.contacts_subview = ContactsSubView::NewFriends;
            if matches!(
                &self.state.incoming_alert,
                Some(a) if a.target == AlertTarget::NewFriends
            ) {
                self.state.incoming_alert = None;
            }
            cx.dismiss_system_notification("friend_requests");
            cx.notify();
        }
    }

    pub fn activate_incoming_alert(&mut self, cx: &mut Context<Self>) {
        let Some(alert) = self.state.incoming_alert.take() else {
            return;
        };
        match alert.target {
            AlertTarget::ChatPeer(peer_id) => {
                self.open_chat_with(peer_id, cx);
            }
            AlertTarget::NewFriends => {
                self.state.active_tab = ActiveTab::Contacts;
                self.state.contacts_subview = ContactsSubView::NewFriends;
                cx.dismiss_system_notification("friend_requests");
                cx.notify();
            }
            AlertTarget::None => {
                cx.notify();
            }
        }
    }

    pub fn dismiss_incoming_alert(&mut self, cx: &mut Context<Self>) {
        self.state.incoming_alert = None;
        cx.notify();
    }

    fn sync_window_title(&mut self, window: &mut Window) {
        let count = if self.state.me.is_some() {
            self.state.total_attention_count()
        } else {
            0
        };
        let desired = notify::format_window_title(&self.base_window_title, count);
        if desired != self.last_window_title {
            window.set_window_title(&desired);
            self.last_window_title = desired;
        }
    }

    fn mark_active_chat_read_if_needed(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.state.active_tab != ActiveTab::Chats {
            return;
        }
        let Some(peer_id) = self.state.selected_chat_peer_id.clone() else {
            return;
        };
        let mut cleared = false;
        if let Some(conv) = self
            .state
            .conversations
            .iter_mut()
            .find(|c| c.peer.id == peer_id)
        {
            if conv.unread_count > 0 {
                conv.unread_count = 0;
                cleared = true;
            }
        }
        if cleared {
            self.backend.send(BackendCommand::MarkRead {
                peer_user_id: peer_id.clone(),
            });
            cx.dismiss_system_notification(&format!("chat:{peer_id}"));
            if matches!(
                &self.state.incoming_alert,
                Some(a) if a.target == AlertTarget::ChatPeer(peer_id.clone())
            ) {
                self.state.incoming_alert = None;
            }
            self.sync_window_title(window);
            cx.notify();
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn dispatch_incoming_notification(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
        tag: String,
        sender_name: String,
        avatar_color: u32,
        badge_label: String,
        preview: String,
        target: AlertTarget,
        show_banner_if_active: bool,
    ) {
        let window_active = window.is_window_active();
        if self.state.notification_sound && (show_banner_if_active || !window_active) {
            notify::play_notification_sound();
        }
        if !self.state.notifications_enabled {
            return;
        }

        let short_preview = notify::truncate_preview(&preview, 64);
        if !window_active {
            window.request_attention();
            cx.show_system_notification(SystemNotification {
                tag: tag.into(),
                title: sender_name.clone().into(),
                body: short_preview.clone().into(),
                actions: vec![],
            });
        }
        if show_banner_if_active || !window_active {
            self.show_in_app_alert(
                sender_name,
                avatar_color,
                badge_label,
                short_preview,
                target,
                cx,
            );
        }
    }

    fn show_in_app_alert(
        &mut self,
        sender_name: String,
        avatar_color: u32,
        badge_label: String,
        preview: String,
        target: AlertTarget,
        cx: &mut Context<Self>,
    ) {
        self.alert_seq = self.alert_seq.wrapping_add(1);
        let seq = self.alert_seq;
        self.state.incoming_alert = Some(IncomingAlert {
            seq,
            sender_name,
            avatar_color,
            badge_label,
            preview,
            target,
        });
        cx.spawn(async move |this, cx| {
            cx.background_executor()
                .timer(std::time::Duration::from_millis(4_500))
                .await;
            let _ = this.update(cx, |app, cx| {
                if app
                    .state
                    .incoming_alert
                    .as_ref()
                    .is_some_and(|a| a.seq == seq)
                {
                    app.state.incoming_alert = None;
                    cx.notify();
                }
            });
        })
        .detach();
    }

    pub fn send_current_text(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(peer_id) = self.state.selected_chat_peer_id.clone() else {
            return;
        };
        let content = self.chat_composer.read(cx).value().trim().to_string();
        if content.is_empty() {
            return;
        }
        if !self.state.connected {
            self.show_toast("当前与服务器断开，正在自动重连，请稍候...", true, cx);
            return;
        }
        let client_msg_id = uuid::Uuid::new_v4().to_string();
        self.state
            .pending_text_sends
            .insert(client_msg_id.clone(), (peer_id.clone(), content.clone()));
        self.chat_composer.update(cx, |input, cx| {
            input.set_value("", window, cx);
        });
        self.backend.send(BackendCommand::SendTextMessage {
            client_msg_id: client_msg_id.clone(),
            to_user_id: peer_id,
            content,
        });
        self.chat_scroll.scroll_to_bottom();
        cx.notify();

        // Safety watchdog: never leave the send button stuck in "发送中..." if the network stalls.
        cx.spawn(async move |this, cx| {
            cx.background_executor()
                .timer(std::time::Duration::from_secs(12))
                .await;
            let _ = this.update(cx, |app, cx| {
                if app.state.pending_text_sends.remove(&client_msg_id).is_some() {
                    app.show_toast("消息发送超时，请检查网络连接", true, cx);
                }
            });
        })
        .detach();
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
        self.show_toast("已发送好友验证请求", false, cx);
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

    pub fn cancel_file_transfer(
        &mut self,
        peer_user_id: String,
        transfer_id: String,
        cx: &mut Context<Self>,
    ) {
        self.backend.send(BackendCommand::CancelFileTransfer {
            peer_user_id,
            transfer_id,
        });
        cx.notify();
    }

    pub fn reconnect_now(&mut self, cx: &mut Context<Self>) {
        self.backend.send(BackendCommand::ReconnectNow);
        cx.notify();
    }

    fn apply_ui_event(&mut self, ev: UiEvent, window: &mut Window, cx: &mut Context<Self>) {
        match ev {
            UiEvent::AuthOk { user } => {
                let was_reconnecting = self.state.reconnecting;
                let was_switching = self.state.switching_server;
                let user_changed = self
                    .state
                    .me
                    .as_ref()
                    .is_some_and(|prev| prev.id != user.id);

                if user_changed {
                    self.state.selected_chat_peer_id = None;
                    self.state.messages_by_peer.clear();
                    self.state.transfers_by_peer.clear();
                    self.state.notices_by_peer.clear();
                    self.state.p2p_status_by_peer.clear();
                }

                if let Some(pw) = self.in_flight_password.take() {
                    self.active_password = Some(pw);
                }

                self.saved_config.auto_login = self.state.auto_login;
                if self.state.auto_login {
                    if let Some(pw) = self.active_password.as_deref() {
                        if let Err(e) = self.saved_config.save_credentials(
                            &self.config_path,
                            &user.username,
                            pw,
                        ) {
                            tracing::warn!("加密保存自动登录凭据失败: {}", e);
                        }
                        let _ = self.saved_config.save_to(&self.config_path);
                    } else if self.saved_config.last_username.as_deref()
                        != Some(user.username.as_str())
                    {
                        self.saved_config.last_username = Some(user.username.clone());
                        let _ = self.saved_config.save_to(&self.config_path);
                    }
                } else {
                    let needs_save = self.saved_config.last_username.as_deref()
                        != Some(user.username.as_str())
                        || self.saved_config.saved_password_enc.is_some();
                    self.saved_config.last_username = Some(user.username.clone());
                    self.saved_config.clear_saved_password();
                    if needs_save {
                        let _ = self.saved_config.save_to(&self.config_path);
                    }
                }

                self.state.auth_busy = false;
                self.state.auto_logging_in = false;
                self.state.auth_error = None;
                self.state.connected = true;
                self.state.reconnecting = false;
                self.state.switching_server = false;
                self.state.reconnect_attempt = 0;
                self.state.me = Some(user);
                if was_switching {
                    self.show_toast(
                        format!("已切换并连接到服务器：{}", self.state.current_server_addr),
                        false,
                        cx,
                    );
                } else if was_reconnecting {
                    self.show_toast(
                        "已自动重新连接服务器，消息与好友状态已同步",
                        false,
                        cx,
                    );
                }
            }
            UiEvent::AuthError(msg) => {
                let was_switching = self.state.switching_server;
                let was_auto_login = self.state.auto_logging_in;
                self.state.auth_busy = false;
                self.state.auto_logging_in = false;
                self.state.reconnecting = false;
                self.state.switching_server = false;
                self.state.connected = false;
                self.in_flight_password = None;
                if was_switching {
                    let target = self.state.current_server_addr.clone();
                    self.active_password = None;
                    self.saved_config.clear_saved_password();
                    let _ = self.saved_config.save_to(&self.config_path);
                    self.state.reset_on_logout();
                    self.state.auth_error = Some(format!(
                        "已切换至新服务器（{target}），但自动登录失败：{msg}，请使用该服务器账号登录或注册"
                    ));
                } else if self.state.me.is_some() {
                    self.show_toast(format!("自动重连认证失败: {msg}，请重新登录"), true, cx);
                } else if was_auto_login {
                    let is_transient_net = msg.starts_with("无法连接")
                        || msg.starts_with("连接聊天服务器超时");
                    if is_transient_net {
                        self.state.auth_error = Some(format!(
                            "自动登录暂未连上服务器：{msg}（恢复后直接点击「登录」即可）"
                        ));
                    } else {
                        self.saved_config.clear_saved_password();
                        let _ = self.saved_config.save_to(&self.config_path);
                        self.state.auth_error =
                            Some(format!("自动登录失败，请重新输入密码：{msg}"));
                    }
                } else {
                    self.state.auth_error = Some(msg);
                }
            }
            UiEvent::Disconnected(reason) => {
                self.state.pending_text_sends.clear();
                if self.state.me.is_some() {
                    self.show_toast(reason, true, cx);
                    self.state.connected = false;
                    self.state.reconnecting = false;
                } else {
                    self.state.auth_busy = false;
                    self.state.auto_logging_in = false;
                    self.in_flight_password = None;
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
                self.state.pending_text_sends.clear();
                for st in self.state.p2p_status_by_peer.values_mut() {
                    if matches!(st, PeerP2pStatus::Punching(_)) {
                        *st = PeerP2pStatus::Unknown;
                    }
                }
            }
            UiEvent::Toast { message, is_error } => {
                if is_error {
                    self.state.pending_text_sends.clear();
                }
                self.show_toast(message, is_error, cx);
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
                let sender_name = req.from_user.nickname.clone();
                let sender_color = req.from_user.avatar_color;
                let greeting = req.greeting.clone();
                self.state.friend_requests.insert(0, req);

                if is_incoming {
                    let viewing_new_friends = window.is_window_active()
                        && self.state.active_tab == ActiveTab::Contacts
                        && self.state.contacts_subview == ContactsSubView::NewFriends;
                    let body = if greeting.trim().is_empty() {
                        "请求添加你为好友".to_string()
                    } else {
                        format!("验证消息：{greeting}")
                    };
                    self.dispatch_incoming_notification(
                        window,
                        cx,
                        "friend_requests".to_string(),
                        format!("{sender_name} 请求加你为好友"),
                        sender_color,
                        "新的朋友".to_string(),
                        body,
                        AlertTarget::NewFriends,
                        !viewing_new_friends,
                    );
                }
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
            UiEvent::TextSendFailed {
                client_msg_id,
                peer_user_id,
                reason,
            } => {
                if let Some((pid, content)) = self.state.pending_text_sends.remove(&client_msg_id) {
                    // Restore unsent draft into the composer if the user is still viewing the same chat
                    // and hasn't typed something else.
                    if pid == peer_user_id
                        && self.state.selected_chat_peer_id.as_deref() == Some(pid.as_str())
                        && self.chat_composer.read(cx).value().trim().is_empty()
                    {
                        self.chat_composer.update(cx, |input, cx| {
                            input.set_value(content, window, cx);
                        });
                    }
                }
                self.show_toast(reason, true, cx);
            }
            UiEvent::MessageDelivered {
                client_msg_id,
                message: msg,
            } => {
                if let Some(cid) = client_msg_id {
                    self.state.pending_text_sends.remove(&cid);
                }
                let Some(me_id) = self.state.me.as_ref().map(|m| m.id.clone()) else {
                    return;
                };
                let is_incoming = msg.from_user_id != me_id;
                let peer_id = if !is_incoming {
                    msg.to_user_id.clone()
                } else {
                    msg.from_user_id.clone()
                };
                let list = self.state.messages_by_peer.entry(peer_id.clone()).or_default();
                let is_new = !list.iter().any(|m| m.id == msg.id);
                if is_new {
                    list.push(msg.clone());
                }

                let is_viewing_pane = self.state.active_tab == ActiveTab::Chats
                    && self.state.selected_chat_peer_id.as_deref() == Some(peer_id.as_str());
                let is_actively_reading = window.is_window_active() && is_viewing_pane;
                let inc_unread = is_incoming && is_new && !is_actively_reading;
                if is_actively_reading && is_incoming {
                    self.backend.send(BackendCommand::MarkRead {
                        peer_user_id: peer_id.clone(),
                    });
                }

                let peer_profile = self.state.find_peer(&peer_id).cloned();
                if let Some(peer) = peer_profile.clone() {
                    self.state.upsert_conversation_preview(
                        peer,
                        msg.content.clone(),
                        msg.created_at_ms,
                        inc_unread,
                    );
                }
                if is_viewing_pane {
                    self.chat_scroll.scroll_to_bottom();
                }

                if is_incoming && is_new && !is_actively_reading {
                    let (sender_name, avatar_color) = peer_profile
                        .map(|p| (p.nickname, p.avatar_color))
                        .unwrap_or_else(|| ("好友消息".to_string(), colors::WECHAT_GREEN));
                    self.dispatch_incoming_notification(
                        window,
                        cx,
                        format!("chat:{peer_id}"),
                        sender_name,
                        avatar_color,
                        "新消息".to_string(),
                        msg.content,
                        AlertTarget::ChatPeer(peer_id),
                        !is_viewing_pane,
                    );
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
            UiEvent::PeerP2pLinkClosed { peer_user_id } => {
                if matches!(
                    self.state.p2p_status_by_peer.get(&peer_user_id),
                    Some(PeerP2pStatus::DirectReady { .. })
                ) {
                    self.state
                        .p2p_status_by_peer
                        .insert(peer_user_id, PeerP2pStatus::Unknown);
                }
            }
            UiEvent::FileTransferUpserted(item) => {
                let peer_id = item.peer_user_id.clone();
                let is_incoming = item.direction == crate::app_state::TransferDirection::Incoming;
                let file_name = item.file_name.clone();
                let file_size = item.file_size;
                let preview = format!("[P2P文件] {}", item.file_name);
                let ts = item.created_at_ms;
                let list = self.state.transfers_by_peer.entry(peer_id.clone()).or_default();
                let is_new = if let Some(existing) =
                    list.iter_mut().find(|f| f.transfer_id == item.transfer_id)
                {
                    *existing = item;
                    false
                } else {
                    list.push(item);
                    true
                };
                let is_viewing_pane = self.state.active_tab == ActiveTab::Chats
                    && self.state.selected_chat_peer_id.as_deref() == Some(peer_id.as_str());
                let is_actively_reading = window.is_window_active() && is_viewing_pane;
                let peer_profile = self.state.find_peer(&peer_id).cloned();
                if let Some(peer) = peer_profile.clone() {
                    self.state.upsert_conversation_preview(
                        peer,
                        preview,
                        ts,
                        is_incoming && is_new && !is_actively_reading,
                    );
                }
                if is_viewing_pane {
                    self.chat_scroll.scroll_to_bottom();
                }
                if is_incoming && is_new {
                    let (sender_name, avatar_color) = peer_profile
                        .map(|p| (p.nickname, p.avatar_color))
                        .unwrap_or_else(|| ("好友".to_string(), colors::WECHAT_GREEN));
                    if is_actively_reading {
                        if self.state.notification_sound {
                            notify::play_notification_sound();
                        }
                    } else {
                        self.dispatch_incoming_notification(
                            window,
                            cx,
                            format!("chat:{peer_id}"),
                            format!("{sender_name} 发来 P2P 文件"),
                            avatar_color,
                            "P2P 文件".to_string(),
                            format!("📎 {} ({})", file_name, format_bytes(file_size)),
                            AlertTarget::ChatPeer(peer_id),
                            !is_viewing_pane,
                        );
                    }
                }
            }
            UiEvent::FileTransferStatusUpdated {
                peer_user_id,
                transfer_id,
                status,
            } => {
                if let Some(list) = self.state.transfers_by_peer.get_mut(&peer_user_id) {
                    if let Some(item) = list.iter_mut().find(|f| f.transfer_id == transfer_id) {
                        // Never allow stale in-flight progress updates to overwrite a terminal state.
                        if !item.status.is_terminal() || status.is_terminal() {
                            item.status = status;
                        }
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
        self.sync_window_title(window);
        cx.notify();
    }
}

impl Render for ChatApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.sync_window_title(window);
        if self.state.me.is_none() {
            return login::render_login(self, window, cx).into_any_element();
        }

        let toast_banner = self.state.toast.clone().map(|(msg, is_err)| {
            let (bg, border, text_col, hover_bg) = if is_err {
                (colors::ERR_BG, 0xFFCCC7, colors::ERR_RED, 0xFFE3E0)
            } else {
                (colors::WECHAT_GREEN_SOFT, 0xB7EB8F, 0x137A3F, 0xD9F7BE)
            };
            div()
                .id("toast-banner")
                .absolute()
                .top(px(12.0))
                .right(px(16.0))
                .flex()
                .items_start()
                .gap_2()
                .px_3()
                .py_2()
                .rounded(px(6.0))
                .bg(colors::c(bg))
                .border_1()
                .border_color(colors::c(border))
                .shadow_md()
                .max_w(px(460.0))
                .cursor_pointer()
                .on_click(cx.listener(|this, _, _, cx| {
                    this.dismiss_toast(cx);
                }))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .text_xs()
                        .text_color(colors::c(text_col))
                        .child(msg),
                )
                .child(
                    div()
                        .id("dismiss-toast")
                        .flex_shrink_0()
                        .cursor_pointer()
                        .rounded(px(4.0))
                        .text_xs()
                        .text_color(colors::c(text_col))
                        .px(px(6.0))
                        .py(px(1.0))
                        .hover(move |s| s.bg(colors::c(hover_bg)))
                        .on_click(cx.listener(|this, _, _, cx| {
                            cx.stop_propagation();
                            this.dismiss_toast(cx);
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

        let alert_top_offset = if self.state.toast.is_some() {
            px(58.0)
        } else {
            px(14.0)
        };
        let incoming_alert_card = self.state.incoming_alert.clone().map(|alert| {
            div()
                .id("incoming-msg-alert-card")
                .absolute()
                .top(alert_top_offset)
                .right(px(16.0))
                .w(px(320.0))
                .p_3()
                .rounded(px(10.0))
                .bg(rgb(0xFFFFFF))
                .border_1()
                .border_color(colors::c(0xDCE2E8))
                .shadow_lg()
                .cursor_pointer()
                .hover(|s| s.bg(colors::c(0xF8FAF9)))
                .on_click(cx.listener(|this, _, _, cx| {
                    this.activate_incoming_alert(cx);
                }))
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_start()
                        .gap_3()
                        .child(render_avatar(
                            &alert.sender_name,
                            alert.avatar_color,
                            38.0,
                            None,
                        ))
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .flex_1()
                                .min_w_0()
                                .gap_1()
                                .child(
                                    div()
                                        .flex()
                                        .flex_row()
                                        .items_center()
                                        .justify_between()
                                        .gap_2()
                                        .child(
                                            div()
                                                .flex()
                                                .items_center()
                                                .gap_1()
                                                .min_w_0()
                                                .child(
                                                    div()
                                                        .text_sm()
                                                        .font_weight(FontWeight::SEMIBOLD)
                                                        .text_color(colors::c(
                                                            colors::TEXT_PRIMARY,
                                                        ))
                                                        .truncate()
                                                        .child(alert.sender_name),
                                                )
                                                .child(
                                                    div()
                                                        .flex_shrink_0()
                                                        .px(px(5.0))
                                                        .py(px(1.0))
                                                        .rounded(px(4.0))
                                                        .bg(colors::c(colors::WECHAT_GREEN_SOFT))
                                                        .text_size(px(10.0))
                                                        .text_color(colors::c(0x137A3F))
                                                        .child(alert.badge_label),
                                                ),
                                        )
                                        .child(
                                            div()
                                                .id("dismiss-incoming-alert")
                                                .flex_shrink_0()
                                                .px_1()
                                                .rounded(px(4.0))
                                                .text_xs()
                                                .text_color(colors::c(colors::TEXT_MUTED))
                                                .hover(|s| s.bg(colors::c(0xEFEFEF)))
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    cx.stop_propagation();
                                                    this.dismiss_incoming_alert(cx);
                                                }))
                                                .child("✕"),
                                        ),
                                )
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(colors::c(colors::TEXT_SECONDARY))
                                        .truncate()
                                        .child(alert.preview),
                                )
                                .child(
                                    div()
                                        .text_size(px(10.0))
                                        .text_color(colors::c(colors::TEXT_MUTED))
                                        .child("点击查看消息"),
                                ),
                        ),
                )
        });

        let modal_overlay = if self.state.settings_open {
            Some(settings_modal::render_settings_modal(self, window, cx).into_any_element())
        } else {
            None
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
            .children(modal_overlay)
            .children(toast_banner)
            .children(incoming_alert_card)
            .into_any_element()
    }
}
