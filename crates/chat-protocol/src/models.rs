use serde::{Deserialize, Serialize};
use std::net::SocketAddr;

/// Public profile for a user (WeChat-style: unique handle/username, display nickname, avatar color).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UserProfile {
    pub id: String,
    pub username: String,
    pub nickname: String,
    pub avatar_color: u32,
    pub signature: String,
    pub online: bool,
}

/// A confirmed friend in the contacts list.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FriendInfo {
    pub user: UserProfile,
    pub remark: Option<String>,
    pub added_at_ms: i64,
}

impl FriendInfo {
    pub fn display_name(&self) -> &str {
        self.remark
            .as_deref()
            .filter(|r| !r.is_empty())
            .unwrap_or(&self.user.nickname)
    }
}

/// Status of a WeChat-style friend verification request.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FriendRequestStatus {
    Pending,
    Accepted,
    Rejected,
}

/// Incoming or outgoing friend request.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FriendRequestItem {
    pub id: String,
    pub from_user: UserProfile,
    pub to_user: UserProfile,
    pub greeting: String,
    pub status: FriendRequestStatus,
    pub created_at_ms: i64,
}

/// Regular server-routed chat message.
/// Note: large files NEVER traverse the server; only text/system records are stored here.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChatMessage {
    pub id: String,
    pub from_user_id: String,
    pub to_user_id: String,
    pub content: String,
    pub created_at_ms: i64,
}

/// Summary of a conversation shown in the middle WeChat chat list.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConversationSummary {
    pub peer: UserProfile,
    pub last_message: Option<String>,
    pub last_message_at_ms: Option<i64>,
    pub unread_count: u32,
}

/// Purpose of a P2P hole-punching negotiation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum P2pPurpose {
    /// Only probe whether peers can punch through NAT and connect directly.
    ConnectivityProbe,
    /// Establish direct QUIC connection to transfer a file without touching the server.
    FileTransfer {
        transfer_id: String,
        file_name: String,
        file_size: u64,
        file_sha256: String,
    },
}

/// Candidate network endpoint advertised during P2P signaling.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CandidateAddr {
    pub addr: SocketAddr,
    pub kind: CandidateKind,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CandidateKind {
    /// Reflexive public IP:port discovered via UDP STUN server.
    ServerReflexive,
    /// Local LAN interface IP:port.
    HostLan,
    /// Loopback IP:port (useful for multi-client local testing).
    Loopback,
}

/// Detected NAT mapping behavior for this client's UDP socket.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NatType {
    #[default]
    Unknown,
    /// Endpoint-Independent Mapping (Cone NAT / Public IP): same external port for all targets.
    Cone,
    /// Symmetric NAT whose external port increments predictably across destinations.
    SymmetricSequential { delta: i32 },
    /// Symmetric NAT whose external port changes unpredictably across destinations.
    SymmetricRandom,
}

impl NatType {
    pub fn is_symmetric(&self) -> bool {
        matches!(
            self,
            Self::SymmetricSequential { .. } | Self::SymmetricRandom
        )
    }

    pub fn label_zh(&self) -> &'static str {
        match self {
            Self::Unknown => "未知 NAT",
            Self::Cone => "锥型 NAT (易直连)",
            Self::SymmetricSequential { .. } => "对称型 NAT-递增 (支持预测穿透)",
            Self::SymmetricRandom => "对称型 NAT-随机 (支持撞洞穿透)",
        }
    }
}

/// Format byte sizes in a human-readable way (e.g. `12.4 MB`).
pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.2} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{} B", bytes)
    }
}
