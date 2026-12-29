use chat_protocol::{
    ChatMessage, ConversationSummary, FriendInfo, FriendRequestItem, NatType, UserProfile,
};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMode {
    Login,
    Register,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveTab {
    Chats,
    Contacts,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContactsSubView {
    NewFriends,
    AddFriend,
    FriendDetail(String),
}

/// Observed P2P direct reachability state for a specific friend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerP2pStatus {
    Unknown,
    Punching(String),
    DirectReady {
        peer_addr: SocketAddr,
        rtt_ms: u32,
        strategy: String,
    },
    Unreachable { reason: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferDirection {
    Outgoing,
    Incoming,
}

#[derive(Debug, Clone, PartialEq)]
pub enum FileTransferStatus {
    /// Exchanging STUN/LAN candidates and running 3-phase progressive UDP hole punching.
    Punching(String),
    /// Direct P2P QUIC link succeeded; waiting for receiver to accept or reject.
    WaitingAccept { peer_addr: SocketAddr },
    /// Streaming directly over P2P QUIC (zero bytes through server).
    Transferring {
        transferred_bytes: u64,
        speed_bps: f64,
    },
    /// Completed and SHA-256 verified over direct P2P.
    Completed { saved_path: Option<PathBuf> },
    /// Receiver explicitly rejected the file.
    Rejected { reason: String },
    /// Transfer cancelled by sender or receiver before completion.
    Cancelled { reason: String },
    /// P2P direct hole punch failed -> strictly refuse file transfer, text chat remains on server.
    FailedDirectUnavailable { reason: String },
}

impl FileTransferStatus {
    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::Completed { .. }
                | Self::Rejected { .. }
                | Self::Cancelled { .. }
                | Self::FailedDirectUnavailable { .. }
        )
    }
}

#[derive(Debug, Clone)]
pub struct FileTransferItem {
    pub transfer_id: String,
    pub peer_user_id: String,
    pub direction: TransferDirection,
    pub file_name: String,
    pub file_size: u64,
    pub local_source_path: Option<PathBuf>,
    pub status: FileTransferStatus,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone)]
pub struct SystemNotice {
    pub text: String,
    pub is_warning: bool,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AlertTarget {
    ChatPeer(String),
    NewFriends,
    None,
}

/// Clickable WeChat-style floating in-app message notification card.
#[derive(Debug, Clone)]
pub struct IncomingAlert {
    pub seq: u64,
    pub sender_name: String,
    pub avatar_color: u32,
    pub badge_label: String,
    pub preview: String,
    pub target: AlertTarget,
}

/// Unified chronological item rendered inside a friend's chat timeline.
#[derive(Debug, Clone)]
pub enum TimelineItem {
    Text(ChatMessage),
    File(FileTransferItem),
    Notice(SystemNotice),
}

impl TimelineItem {
    pub fn created_at_ms(&self) -> i64 {
        match self {
            Self::Text(m) => m.created_at_ms,
            Self::File(f) => f.created_at_ms,
            Self::Notice(n) => n.created_at_ms,
        }
    }
}

/// Complete client UI state owned by the GPUI root entity.
pub struct ClientState {
    pub auth_mode: AuthMode,
    pub auth_busy: bool,
    pub auto_login: bool,
    pub auto_logging_in: bool,
    pub auth_error: Option<String>,
    pub connected: bool,
    pub reconnecting: bool,
    pub reconnect_attempt: u32,
    pub reconnect_delay_secs: u64,
    pub me: Option<UserProfile>,

    pub active_tab: ActiveTab,
    pub contacts_subview: ContactsSubView,
    pub selected_chat_peer_id: Option<String>,

    pub friends: Vec<FriendInfo>,
    pub friend_requests: Vec<FriendRequestItem>,
    pub conversations: Vec<ConversationSummary>,
    pub search_results: Vec<UserProfile>,
    pub search_executed: bool,

    /// Server-routed text chat history per friend (`peer_user_id -> Vec<ChatMessage>`).
    pub messages_by_peer: HashMap<String, Vec<ChatMessage>>,
    /// In-flight outgoing text messages awaiting server echo (`client_msg_id -> (peer_user_id, content)`).
    pub pending_text_sends: HashMap<String, (String, String)>,
    /// Direct P2P file transfers per friend (`peer_user_id -> Vec<FileTransferItem>`).
    pub transfers_by_peer: HashMap<String, Vec<FileTransferItem>>,
    /// Local system notices (e.g. P2P hole-punch success/fallback notice) per friend.
    pub notices_by_peer: HashMap<String, Vec<SystemNotice>>,
    /// Latest P2P direct reachability status per friend.
    pub p2p_status_by_peer: HashMap<String, PeerP2pStatus>,

    /// Local P2P socket / STUN diagnostics.
    pub local_udp_addr: Option<SocketAddr>,
    pub reflexive_addr: Option<SocketAddr>,
    pub local_nat_type: NatType,
    pub simulate_nat_block: bool,

    /// Server address configuration & dynamic settings modal state.
    pub current_server_addr: String,
    pub recent_servers: Vec<String>,
    pub settings_open: bool,
    pub settings_error: Option<String>,
    pub switching_server: bool,

    /// Notification preferences & active clickable floating message alert.
    pub notifications_enabled: bool,
    pub notification_sound: bool,
    pub incoming_alert: Option<IncomingAlert>,

    /// Ephemeral top toast banner (errors or quick feedback).
    pub toast: Option<(String, bool)>,
}

impl Default for ClientState {
    fn default() -> Self {
        Self {
            auth_mode: AuthMode::Login,
            auth_busy: false,
            auto_login: true,
            auto_logging_in: false,
            auth_error: None,
            connected: false,
            reconnecting: false,
            reconnect_attempt: 0,
            reconnect_delay_secs: 0,
            me: None,
            active_tab: ActiveTab::Chats,
            contacts_subview: ContactsSubView::NewFriends,
            selected_chat_peer_id: None,
            friends: Vec::new(),
            friend_requests: Vec::new(),
            conversations: Vec::new(),
            search_results: Vec::new(),
            search_executed: false,
            messages_by_peer: HashMap::new(),
            pending_text_sends: HashMap::new(),
            transfers_by_peer: HashMap::new(),
            notices_by_peer: HashMap::new(),
            p2p_status_by_peer: HashMap::new(),
            local_udp_addr: None,
            reflexive_addr: None,
            local_nat_type: NatType::Unknown,
            simulate_nat_block: false,
            current_server_addr: crate::config::DEFAULT_SERVER_ADDR.to_string(),
            recent_servers: vec![crate::config::DEFAULT_SERVER_ADDR.to_string()],
            settings_open: false,
            settings_error: None,
            switching_server: false,
            notifications_enabled: true,
            notification_sound: true,
            incoming_alert: None,
            toast: None,
        }
    }
}

impl ClientState {
    pub fn is_sending_to(&self, peer_id: &str) -> bool {
        self.pending_text_sends
            .values()
            .any(|(pid, _)| pid == peer_id)
    }

    pub fn total_unread(&self) -> u32 {
        self.conversations.iter().map(|c| c.unread_count).sum()
    }

    pub fn pending_incoming_requests(&self) -> usize {
        let Some(me) = self.me.as_ref() else {
            return 0;
        };
        self.friend_requests
            .iter()
            .filter(|r| {
                r.to_user.id == me.id && r.status == chat_protocol::FriendRequestStatus::Pending
            })
            .count()
    }

    pub fn find_peer(&self, peer_id: &str) -> Option<&UserProfile> {
        self.friends
            .iter()
            .find(|f| f.user.id == peer_id)
            .map(|f| &f.user)
            .or_else(|| {
                self.conversations
                    .iter()
                    .find(|c| c.peer.id == peer_id)
                    .map(|c| &c.peer)
            })
    }

    pub fn is_friend(&self, user_id: &str) -> bool {
        self.friends.iter().any(|f| f.user.id == user_id)
    }

    pub fn has_pending_request_with(&self, user_id: &str) -> bool {
        self.friend_requests.iter().any(|r| {
            r.status == chat_protocol::FriendRequestStatus::Pending
                && (r.from_user.id == user_id || r.to_user.id == user_id)
        })
    }

    pub fn add_notice(&mut self, peer_user_id: &str, text: impl Into<String>, is_warning: bool) {
        let text = text.into();
        let now = chrono::Utc::now().timestamp_millis();
        let list = self
            .notices_by_peer
            .entry(peer_user_id.to_string())
            .or_default();
        // Guard against duplicate back-to-back system notices within 2 seconds.
        if let Some(last) = list.last() {
            if last.text == text && (now - last.created_at_ms).abs() < 2_000 {
                return;
            }
        }
        list.push(SystemNotice {
            text,
            is_warning,
            created_at_ms: now,
        });
    }

    pub fn upsert_conversation_preview(
        &mut self,
        peer: UserProfile,
        preview: String,
        ts_ms: i64,
        increment_unread: bool,
    ) {
        if let Some(conv) = self.conversations.iter_mut().find(|c| c.peer.id == peer.id) {
            conv.peer = peer;
            conv.last_message = Some(preview);
            conv.last_message_at_ms = Some(ts_ms);
            if increment_unread {
                conv.unread_count += 1;
            }
        } else {
            self.conversations.push(ConversationSummary {
                peer,
                last_message: Some(preview),
                last_message_at_ms: Some(ts_ms),
                unread_count: if increment_unread { 1 } else { 0 },
            });
        }
        self.conversations.sort_by(|a, b| {
            b.last_message_at_ms
                .unwrap_or(0)
                .cmp(&a.last_message_at_ms.unwrap_or(0))
        });
    }

    /// Build the chronologically merged timeline of server text messages, P2P file cards,
    /// and system notices for a given peer.
    pub fn merged_timeline(&self, peer_id: &str) -> Vec<TimelineItem> {
        let mut items = Vec::new();
        if let Some(msgs) = self.messages_by_peer.get(peer_id) {
            for m in msgs {
                items.push(TimelineItem::Text(m.clone()));
            }
        }
        if let Some(files) = self.transfers_by_peer.get(peer_id) {
            for f in files {
                items.push(TimelineItem::File(f.clone()));
            }
        }
        if let Some(notices) = self.notices_by_peer.get(peer_id) {
            for n in notices {
                items.push(TimelineItem::Notice(n.clone()));
            }
        }
        items.sort_by_key(|item| item.created_at_ms());
        items
    }

    pub fn total_attention_count(&self) -> usize {
        self.total_unread() as usize + self.pending_incoming_requests()
    }

    pub fn reset_on_logout(&mut self) {
        let nat_block = self.simulate_nat_block;
        let local_udp = self.local_udp_addr;
        let reflexive = self.reflexive_addr;
        let nat_type = self.local_nat_type;
        let current_server = self.current_server_addr.clone();
        let recent_servers = self.recent_servers.clone();
        let notifications_enabled = self.notifications_enabled;
        let notification_sound = self.notification_sound;
        let auto_login = self.auto_login;
        *self = Self::default();
        self.simulate_nat_block = nat_block;
        self.local_udp_addr = local_udp;
        self.reflexive_addr = reflexive;
        self.local_nat_type = nat_type;
        self.current_server_addr = current_server;
        self.recent_servers = recent_servers;
        self.notifications_enabled = notifications_enabled;
        self.notification_sound = notification_sound;
        self.auto_login = auto_login;
    }
}
