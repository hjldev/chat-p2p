use crate::models::{
    CandidateAddr, ChatMessage, ConversationSummary, FriendInfo, FriendRequestItem, NatType,
    P2pPurpose, UserProfile,
};
use serde::{Deserialize, Serialize};

/// Messages sent from the GPUI client to the central server over WebSocket.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientPacket {
    /// Register a new account (WeChat ID + nickname + password + optional invite code).
    Register {
        username: String,
        nickname: String,
        password: String,
        #[serde(default)]
        invite_code: String,
    },
    /// Log in with username and password.
    Login { username: String, password: String },
    /// Fetch initial bootstrap state (friends, pending requests, conversations).
    SyncState,
    /// Search users by username or nickname (WeChat "添加朋友").
    SearchUsers { query: String },
    /// Send a friend verification request.
    SendFriendRequest {
        to_user_id: String,
        greeting: String,
    },
    /// Accept or reject an incoming friend request.
    RespondFriendRequest { request_id: String, accept: bool },
    /// Load chat message history with a friend.
    LoadHistory {
        peer_user_id: String,
        limit: u32,
    },
    /// Mark messages from a friend as read.
    MarkRead { peer_user_id: String },
    /// Send a regular text message through the server.
    SendTextMessage {
        client_msg_id: String,
        to_user_id: String,
        content: String,
    },
    /// Initiate P2P NAT hole-punching signaling with an online friend.
    /// Server ONLY coordinates candidates & TLS cert fingerprints — NEVER relays file bytes.
    P2pOffer {
        session_id: String,
        to_user_id: String,
        purpose: P2pPurpose,
        candidates: Vec<CandidateAddr>,
        cert_sha256: String,
        #[serde(default)]
        nat_type: NatType,
    },
    /// Responder's signaling reply containing its own STUN/LAN candidates & TLS cert fingerprint.
    P2pAnswer {
        session_id: String,
        to_user_id: String,
        candidates: Vec<CandidateAddr>,
        cert_sha256: String,
        #[serde(default)]
        nat_type: NatType,
    },
    /// Notify peer/server that P2P hole punching was declined or failed locally.
    P2pAbort {
        session_id: String,
        to_user_id: String,
        reason: String,
    },
    /// Heartbeat ping.
    Ping,
}

/// Messages pushed from the central server to the client over WebSocket.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerPacket {
    AuthOk {
        user: UserProfile,
        stun_port: u16,
        #[serde(default)]
        stun_alt_port: Option<u16>,
    },
    AuthError {
        message: String,
    },
    Error {
        message: String,
    },
    StateSynced {
        me: UserProfile,
        friends: Vec<FriendInfo>,
        friend_requests: Vec<FriendRequestItem>,
        conversations: Vec<ConversationSummary>,
    },
    SearchResults {
        query: String,
        users: Vec<UserProfile>,
    },
    FriendRequestCreated {
        request: FriendRequestItem,
    },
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
    /// Forwarded P2P offer from a friend asking to initiate NAT hole punching.
    P2pIncomingOffer {
        session_id: String,
        from_user_id: String,
        purpose: P2pPurpose,
        candidates: Vec<CandidateAddr>,
        cert_sha256: String,
        #[serde(default)]
        nat_type: NatType,
    },
    /// Synchronized signal telling the initiator that the peer answered and both should punch NOW.
    P2pPeerAnswer {
        session_id: String,
        from_user_id: String,
        candidates: Vec<CandidateAddr>,
        cert_sha256: String,
        #[serde(default)]
        nat_type: NatType,
    },
    /// P2P signaling could not proceed (e.g. peer offline, not friends, or aborted).
    P2pSignalingFailed {
        session_id: String,
        peer_user_id: String,
        reason: String,
    },
    Pong,
}
