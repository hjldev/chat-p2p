use crate::models::{
    CandidateAddr, CandidateKind, ChatMessage, ConversationSummary, FriendInfo, FriendRequestItem,
    FriendRequestStatus, NatType, P2pPurpose, UserProfile,
};
use crate::ws::{ClientPacket, ServerPacket};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use thiserror::Error;
use uuid::Uuid;

const MAX_COLLECTION_LEN: usize = 100_000;
const MAX_STRING_LEN: usize = 4 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum BinaryCodecError {
    #[error("binary payload truncated unexpectedly")]
    UnexpectedEof,
    #[error("invalid enum tag {0}")]
    InvalidTag(u8),
    #[error("invalid UTF-8 string: {0}")]
    InvalidUtf8(#[from] std::str::Utf8Error),
    #[error("varint overflow")]
    VarintOverflow,
    #[error("field length exceeds protocol limit: {0}")]
    LengthLimitExceeded(usize),
    #[error("trailing unread bytes: {0}")]
    TrailingBytes(usize),
}

pub type Result<T> = std::result::Result<T, BinaryCodecError>;

/// Trait for compact, zero-field-name binary encoding of protocol packets.
pub trait BinaryPacket: Sized {
    fn encode_binary(&self) -> Vec<u8>;
    fn decode_binary(bytes: &[u8]) -> Result<Self>;
}

impl BinaryPacket for ClientPacket {
    fn encode_binary(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(64);
        encode_client_packet(&mut w, self);
        w.into_inner()
    }

    fn decode_binary(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        let pkt = decode_client_packet(&mut r)?;
        r.finish()?;
        Ok(pkt)
    }
}

impl BinaryPacket for ServerPacket {
    fn encode_binary(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(128);
        encode_server_packet(&mut w, self);
        w.into_inner()
    }

    fn decode_binary(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        let pkt = decode_server_packet(&mut r)?;
        r.finish()?;
        Ok(pkt)
    }
}

// ---------------------------------------------------------------------------
// Low-level varint + compact-UUID + SocketAddr writer / reader
// ---------------------------------------------------------------------------

struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
        }
    }

    fn into_inner(self) -> Vec<u8> {
        self.buf
    }

    #[inline]
    fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    #[inline]
    fn bool(&mut self, v: bool) {
        self.u8(u8::from(v));
    }

    #[inline]
    fn u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    #[inline]
    fn u32_varint(&mut self, v: u32) {
        self.u64_varint(v as u64);
    }

    #[inline]
    fn u64_varint(&mut self, mut v: u64) {
        while v >= 0x80 {
            self.buf.push((v as u8 & 0x7F) | 0x80);
            v >>= 7;
        }
        self.buf.push(v as u8);
    }

    #[inline]
    fn i32_varint(&mut self, v: i32) {
        let zz = ((v << 1) ^ (v >> 31)) as u32;
        self.u64_varint(zz as u64);
    }

    #[inline]
    fn i64_varint(&mut self, v: i64) {
        let zz = ((v << 1) ^ (v >> 63)) as u64;
        self.u64_varint(zz);
    }

    fn str(&mut self, s: &str) {
        self.u64_varint(s.len() as u64);
        self.buf.extend_from_slice(s.as_bytes());
    }

    /// Encodes a UUID string as 17 bytes (`0x00` + 16 raw bytes) instead of 37 ASCII bytes,
    /// while seamlessly falling back to UTF-8 (`0x01` + len + bytes) for arbitrary IDs.
    fn compact_id(&mut self, s: &str) {
        if s.len() == 36 {
            if let Ok(u) = Uuid::parse_str(s) {
                if u.hyphenated().to_string() == s {
                    self.u8(0);
                    self.buf.extend_from_slice(u.as_bytes());
                    return;
                }
            }
        }
        self.u8(1);
        self.str(s);
    }

    fn opt_str(&mut self, opt: &Option<String>) {
        match opt {
            None => self.u8(0),
            Some(s) => {
                self.u8(1);
                self.str(s);
            }
        }
    }

    fn opt_compact_id(&mut self, opt: &Option<String>) {
        match opt {
            None => self.u8(0),
            Some(s) => {
                self.u8(1);
                self.compact_id(s);
            }
        }
    }

    /// Encodes 64-char lowercase SHA-256 hex strings as 32 raw bytes (`0x00` + 32B) or empty (`0x02`),
    /// falling back to raw UTF-8 (`0x01` + str) for non-standard values.
    fn compact_sha256(&mut self, s: &str) {
        if s.is_empty() {
            self.u8(2);
            return;
        }
        if s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
            if let Ok(raw) = hex::decode(s) {
                if raw.len() == 32 {
                    self.u8(0);
                    self.buf.extend_from_slice(&raw);
                    return;
                }
            }
        }
        self.u8(1);
        self.str(s);
    }

    fn socket_addr(&mut self, addr: SocketAddr) {
        match addr {
            SocketAddr::V4(v4) => {
                self.u8(4);
                self.buf.extend_from_slice(&v4.ip().octets());
                self.u16(v4.port());
            }
            SocketAddr::V6(v6) => {
                self.u8(6);
                self.buf.extend_from_slice(&v6.ip().octets());
                self.u16(v6.port());
            }
        }
    }

    fn vec<T>(&mut self, items: &[T], mut f: impl FnMut(&mut Self, &T)) {
        self.u64_varint(items.len() as u64);
        for item in items {
            f(self, item);
        }
    }
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn finish(self) -> Result<()> {
        if self.pos != self.buf.len() {
            return Err(BinaryCodecError::TrailingBytes(self.buf.len() - self.pos));
        }
        Ok(())
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(BinaryCodecError::UnexpectedEof)?;
        if end > self.buf.len() {
            return Err(BinaryCodecError::UnexpectedEof);
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    #[inline]
    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    #[inline]
    fn bool(&mut self) -> Result<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(BinaryCodecError::InvalidTag(other)),
        }
    }

    #[inline]
    fn u16(&mut self) -> Result<u16> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    #[inline]
    fn u64_varint(&mut self) -> Result<u64> {
        let mut out = 0u64;
        let mut shift = 0u32;
        for _ in 0..10 {
            let b = self.u8()?;
            if shift == 63 && b > 1 {
                return Err(BinaryCodecError::VarintOverflow);
            }
            out |= ((b & 0x7F) as u64) << shift;
            if b & 0x80 == 0 {
                return Ok(out);
            }
            shift += 7;
        }
        Err(BinaryCodecError::VarintOverflow)
    }

    #[inline]
    fn u32_varint(&mut self) -> Result<u32> {
        let v = self.u64_varint()?;
        u32::try_from(v).map_err(|_| BinaryCodecError::VarintOverflow)
    }

    #[inline]
    fn i32_varint(&mut self) -> Result<i32> {
        let zz = self.u32_varint()?;
        Ok(((zz >> 1) as i32) ^ -((zz & 1) as i32))
    }

    #[inline]
    fn i64_varint(&mut self) -> Result<i64> {
        let zz = self.u64_varint()?;
        Ok(((zz >> 1) as i64) ^ -((zz & 1) as i64))
    }

    fn str(&mut self) -> Result<String> {
        let len = usize::try_from(self.u64_varint()?).map_err(|_| BinaryCodecError::VarintOverflow)?;
        if len > MAX_STRING_LEN {
            return Err(BinaryCodecError::LengthLimitExceeded(len));
        }
        let bytes = self.take(len)?;
        Ok(std::str::from_utf8(bytes)?.to_string())
    }

    fn compact_id(&mut self) -> Result<String> {
        match self.u8()? {
            0 => {
                let raw: [u8; 16] = self.take(16)?.try_into().unwrap();
                Ok(Uuid::from_bytes(raw).hyphenated().to_string())
            }
            1 => self.str(),
            other => Err(BinaryCodecError::InvalidTag(other)),
        }
    }

    fn opt_str(&mut self) -> Result<Option<String>> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.str()?)),
            other => Err(BinaryCodecError::InvalidTag(other)),
        }
    }

    fn opt_compact_id(&mut self) -> Result<Option<String>> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.compact_id()?)),
            other => Err(BinaryCodecError::InvalidTag(other)),
        }
    }

    fn compact_sha256(&mut self) -> Result<String> {
        match self.u8()? {
            0 => Ok(hex::encode(self.take(32)?)),
            1 => self.str(),
            2 => Ok(String::new()),
            other => Err(BinaryCodecError::InvalidTag(other)),
        }
    }

    fn socket_addr(&mut self) -> Result<SocketAddr> {
        match self.u8()? {
            4 => {
                let ip: [u8; 4] = self.take(4)?.try_into().unwrap();
                let port = self.u16()?;
                Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), port))
            }
            6 => {
                let ip: [u8; 16] = self.take(16)?.try_into().unwrap();
                let port = self.u16()?;
                Ok(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip)), port))
            }
            other => Err(BinaryCodecError::InvalidTag(other)),
        }
    }

    fn vec<T>(&mut self, mut f: impl FnMut(&mut Self) -> Result<T>) -> Result<Vec<T>> {
        let len = usize::try_from(self.u64_varint()?).map_err(|_| BinaryCodecError::VarintOverflow)?;
        if len > MAX_COLLECTION_LEN {
            return Err(BinaryCodecError::LengthLimitExceeded(len));
        }
        let mut out = Vec::with_capacity(len.min(1024));
        for _ in 0..len {
            out.push(f(self)?);
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// Domain models
// ---------------------------------------------------------------------------

fn encode_user_profile(w: &mut Writer, u: &UserProfile) {
    w.compact_id(&u.id);
    w.str(&u.username);
    w.str(&u.nickname);
    w.u32_varint(u.avatar_color);
    w.str(&u.signature);
    w.bool(u.online);
}

fn decode_user_profile(r: &mut Reader<'_>) -> Result<UserProfile> {
    Ok(UserProfile {
        id: r.compact_id()?,
        username: r.str()?,
        nickname: r.str()?,
        avatar_color: r.u32_varint()?,
        signature: r.str()?,
        online: r.bool()?,
    })
}

fn encode_friend_info(w: &mut Writer, f: &FriendInfo) {
    encode_user_profile(w, &f.user);
    w.opt_str(&f.remark);
    w.i64_varint(f.added_at_ms);
}

fn decode_friend_info(r: &mut Reader<'_>) -> Result<FriendInfo> {
    Ok(FriendInfo {
        user: decode_user_profile(r)?,
        remark: r.opt_str()?,
        added_at_ms: r.i64_varint()?,
    })
}

fn encode_friend_request(w: &mut Writer, req: &FriendRequestItem) {
    w.compact_id(&req.id);
    encode_user_profile(w, &req.from_user);
    encode_user_profile(w, &req.to_user);
    w.str(&req.greeting);
    w.u8(match req.status {
        FriendRequestStatus::Pending => 0,
        FriendRequestStatus::Accepted => 1,
        FriendRequestStatus::Rejected => 2,
    });
    w.i64_varint(req.created_at_ms);
}

fn decode_friend_request(r: &mut Reader<'_>) -> Result<FriendRequestItem> {
    let id = r.compact_id()?;
    let from_user = decode_user_profile(r)?;
    let to_user = decode_user_profile(r)?;
    let greeting = r.str()?;
    let status = match r.u8()? {
        0 => FriendRequestStatus::Pending,
        1 => FriendRequestStatus::Accepted,
        2 => FriendRequestStatus::Rejected,
        other => return Err(BinaryCodecError::InvalidTag(other)),
    };
    let created_at_ms = r.i64_varint()?;
    Ok(FriendRequestItem {
        id,
        from_user,
        to_user,
        greeting,
        status,
        created_at_ms,
    })
}

fn encode_chat_message(w: &mut Writer, m: &ChatMessage) {
    w.compact_id(&m.id);
    w.compact_id(&m.from_user_id);
    w.compact_id(&m.to_user_id);
    w.str(&m.content);
    w.i64_varint(m.created_at_ms);
}

fn decode_chat_message(r: &mut Reader<'_>) -> Result<ChatMessage> {
    Ok(ChatMessage {
        id: r.compact_id()?,
        from_user_id: r.compact_id()?,
        to_user_id: r.compact_id()?,
        content: r.str()?,
        created_at_ms: r.i64_varint()?,
    })
}

fn encode_conversation(w: &mut Writer, c: &ConversationSummary) {
    encode_user_profile(w, &c.peer);
    w.opt_str(&c.last_message);
    match c.last_message_at_ms {
        None => w.u8(0),
        Some(ts) => {
            w.u8(1);
            w.i64_varint(ts);
        }
    }
    w.u32_varint(c.unread_count);
}

fn decode_conversation(r: &mut Reader<'_>) -> Result<ConversationSummary> {
    let peer = decode_user_profile(r)?;
    let last_message = r.opt_str()?;
    let last_message_at_ms = match r.u8()? {
        0 => None,
        1 => Some(r.i64_varint()?),
        other => return Err(BinaryCodecError::InvalidTag(other)),
    };
    let unread_count = r.u32_varint()?;
    Ok(ConversationSummary {
        peer,
        last_message,
        last_message_at_ms,
        unread_count,
    })
}

fn encode_p2p_purpose(w: &mut Writer, p: &P2pPurpose) {
    match p {
        P2pPurpose::ConnectivityProbe => w.u8(0),
        P2pPurpose::FileTransfer {
            transfer_id,
            file_name,
            file_size,
            file_sha256,
        } => {
            w.u8(1);
            w.compact_id(transfer_id);
            w.str(file_name);
            w.u64_varint(*file_size);
            w.compact_sha256(file_sha256);
        }
    }
}

fn decode_p2p_purpose(r: &mut Reader<'_>) -> Result<P2pPurpose> {
    match r.u8()? {
        0 => Ok(P2pPurpose::ConnectivityProbe),
        1 => Ok(P2pPurpose::FileTransfer {
            transfer_id: r.compact_id()?,
            file_name: r.str()?,
            file_size: r.u64_varint()?,
            file_sha256: r.compact_sha256()?,
        }),
        other => Err(BinaryCodecError::InvalidTag(other)),
    }
}

fn encode_candidate(w: &mut Writer, c: &CandidateAddr) {
    w.socket_addr(c.addr);
    w.u8(match c.kind {
        CandidateKind::ServerReflexive => 0,
        CandidateKind::HostLan => 1,
        CandidateKind::Loopback => 2,
    });
}

fn decode_candidate(r: &mut Reader<'_>) -> Result<CandidateAddr> {
    let addr = r.socket_addr()?;
    let kind = match r.u8()? {
        0 => CandidateKind::ServerReflexive,
        1 => CandidateKind::HostLan,
        2 => CandidateKind::Loopback,
        other => return Err(BinaryCodecError::InvalidTag(other)),
    };
    Ok(CandidateAddr { addr, kind })
}

fn encode_nat_type(w: &mut Writer, n: NatType) {
    match n {
        NatType::Unknown => w.u8(0),
        NatType::Cone => w.u8(1),
        NatType::SymmetricSequential { delta } => {
            w.u8(2);
            w.i32_varint(delta);
        }
        NatType::SymmetricRandom => w.u8(3),
    }
}

fn decode_nat_type(r: &mut Reader<'_>) -> Result<NatType> {
    match r.u8()? {
        0 => Ok(NatType::Unknown),
        1 => Ok(NatType::Cone),
        2 => Ok(NatType::SymmetricSequential {
            delta: r.i32_varint()?,
        }),
        3 => Ok(NatType::SymmetricRandom),
        other => Err(BinaryCodecError::InvalidTag(other)),
    }
}

// ---------------------------------------------------------------------------
// ClientPacket & ServerPacket codecs
// ---------------------------------------------------------------------------

fn encode_client_packet(w: &mut Writer, pkt: &ClientPacket) {
    match pkt {
        ClientPacket::Register {
            username,
            nickname,
            password,
            invite_code,
        } => {
            w.u8(1);
            w.str(username);
            w.str(nickname);
            w.str(password);
            w.str(invite_code);
        }
        ClientPacket::Login { username, password } => {
            w.u8(2);
            w.str(username);
            w.str(password);
        }
        ClientPacket::SyncState => w.u8(3),
        ClientPacket::SearchUsers { query } => {
            w.u8(4);
            w.str(query);
        }
        ClientPacket::SendFriendRequest {
            to_user_id,
            greeting,
        } => {
            w.u8(5);
            w.compact_id(to_user_id);
            w.str(greeting);
        }
        ClientPacket::RespondFriendRequest { request_id, accept } => {
            w.u8(6);
            w.compact_id(request_id);
            w.bool(*accept);
        }
        ClientPacket::LoadHistory {
            peer_user_id,
            limit,
        } => {
            w.u8(7);
            w.compact_id(peer_user_id);
            w.u32_varint(*limit);
        }
        ClientPacket::MarkRead { peer_user_id } => {
            w.u8(8);
            w.compact_id(peer_user_id);
        }
        ClientPacket::SendTextMessage {
            client_msg_id,
            to_user_id,
            content,
        } => {
            w.u8(9);
            w.compact_id(client_msg_id);
            w.compact_id(to_user_id);
            w.str(content);
        }
        ClientPacket::P2pOffer {
            session_id,
            to_user_id,
            purpose,
            candidates,
            cert_sha256,
            nat_type,
        } => {
            w.u8(10);
            w.compact_id(session_id);
            w.compact_id(to_user_id);
            encode_p2p_purpose(w, purpose);
            w.vec(candidates, encode_candidate);
            w.compact_sha256(cert_sha256);
            encode_nat_type(w, *nat_type);
        }
        ClientPacket::P2pAnswer {
            session_id,
            to_user_id,
            candidates,
            cert_sha256,
            nat_type,
        } => {
            w.u8(11);
            w.compact_id(session_id);
            w.compact_id(to_user_id);
            w.vec(candidates, encode_candidate);
            w.compact_sha256(cert_sha256);
            encode_nat_type(w, *nat_type);
        }
        ClientPacket::P2pAbort {
            session_id,
            to_user_id,
            reason,
        } => {
            w.u8(12);
            w.compact_id(session_id);
            w.compact_id(to_user_id);
            w.str(reason);
        }
        ClientPacket::Ping => w.u8(13),
    }
}

fn decode_client_packet(r: &mut Reader<'_>) -> Result<ClientPacket> {
    match r.u8()? {
        1 => Ok(ClientPacket::Register {
            username: r.str()?,
            nickname: r.str()?,
            password: r.str()?,
            invite_code: r.str()?,
        }),
        2 => Ok(ClientPacket::Login {
            username: r.str()?,
            password: r.str()?,
        }),
        3 => Ok(ClientPacket::SyncState),
        4 => Ok(ClientPacket::SearchUsers { query: r.str()? }),
        5 => Ok(ClientPacket::SendFriendRequest {
            to_user_id: r.compact_id()?,
            greeting: r.str()?,
        }),
        6 => Ok(ClientPacket::RespondFriendRequest {
            request_id: r.compact_id()?,
            accept: r.bool()?,
        }),
        7 => Ok(ClientPacket::LoadHistory {
            peer_user_id: r.compact_id()?,
            limit: r.u32_varint()?,
        }),
        8 => Ok(ClientPacket::MarkRead {
            peer_user_id: r.compact_id()?,
        }),
        9 => Ok(ClientPacket::SendTextMessage {
            client_msg_id: r.compact_id()?,
            to_user_id: r.compact_id()?,
            content: r.str()?,
        }),
        10 => Ok(ClientPacket::P2pOffer {
            session_id: r.compact_id()?,
            to_user_id: r.compact_id()?,
            purpose: decode_p2p_purpose(r)?,
            candidates: r.vec(decode_candidate)?,
            cert_sha256: r.compact_sha256()?,
            nat_type: decode_nat_type(r)?,
        }),
        11 => Ok(ClientPacket::P2pAnswer {
            session_id: r.compact_id()?,
            to_user_id: r.compact_id()?,
            candidates: r.vec(decode_candidate)?,
            cert_sha256: r.compact_sha256()?,
            nat_type: decode_nat_type(r)?,
        }),
        12 => Ok(ClientPacket::P2pAbort {
            session_id: r.compact_id()?,
            to_user_id: r.compact_id()?,
            reason: r.str()?,
        }),
        13 => Ok(ClientPacket::Ping),
        other => Err(BinaryCodecError::InvalidTag(other)),
    }
}

fn encode_server_packet(w: &mut Writer, pkt: &ServerPacket) {
    match pkt {
        ServerPacket::AuthOk {
            user,
            stun_port,
            stun_alt_port,
        } => {
            w.u8(1);
            encode_user_profile(w, user);
            w.u16(*stun_port);
            match stun_alt_port {
                None => w.u8(0),
                Some(p) => {
                    w.u8(1);
                    w.u16(*p);
                }
            }
        }
        ServerPacket::AuthError { message } => {
            w.u8(2);
            w.str(message);
        }
        ServerPacket::Error { message } => {
            w.u8(3);
            w.str(message);
        }
        ServerPacket::StateSynced {
            me,
            friends,
            friend_requests,
            conversations,
        } => {
            w.u8(4);
            encode_user_profile(w, me);
            w.vec(friends, encode_friend_info);
            w.vec(friend_requests, encode_friend_request);
            w.vec(conversations, encode_conversation);
        }
        ServerPacket::SearchResults { query, users } => {
            w.u8(5);
            w.str(query);
            w.vec(users, encode_user_profile);
        }
        ServerPacket::FriendRequestCreated { request } => {
            w.u8(6);
            encode_friend_request(w, request);
        }
        ServerPacket::FriendRequestUpdated {
            request,
            new_friend,
        } => {
            w.u8(7);
            encode_friend_request(w, request);
            match new_friend {
                None => w.u8(0),
                Some(f) => {
                    w.u8(1);
                    encode_friend_info(w, f);
                }
            }
        }
        ServerPacket::PresenceChanged { user_id, online } => {
            w.u8(8);
            w.compact_id(user_id);
            w.bool(*online);
        }
        ServerPacket::HistoryLoaded {
            peer_user_id,
            messages,
        } => {
            w.u8(9);
            w.compact_id(peer_user_id);
            w.vec(messages, encode_chat_message);
        }
        ServerPacket::MessageDelivered {
            client_msg_id,
            message,
        } => {
            w.u8(10);
            w.opt_compact_id(client_msg_id);
            encode_chat_message(w, message);
        }
        ServerPacket::P2pIncomingOffer {
            session_id,
            from_user_id,
            purpose,
            candidates,
            cert_sha256,
            nat_type,
        } => {
            w.u8(11);
            w.compact_id(session_id);
            w.compact_id(from_user_id);
            encode_p2p_purpose(w, purpose);
            w.vec(candidates, encode_candidate);
            w.compact_sha256(cert_sha256);
            encode_nat_type(w, *nat_type);
        }
        ServerPacket::P2pPeerAnswer {
            session_id,
            from_user_id,
            candidates,
            cert_sha256,
            nat_type,
        } => {
            w.u8(12);
            w.compact_id(session_id);
            w.compact_id(from_user_id);
            w.vec(candidates, encode_candidate);
            w.compact_sha256(cert_sha256);
            encode_nat_type(w, *nat_type);
        }
        ServerPacket::P2pSignalingFailed {
            session_id,
            peer_user_id,
            reason,
        } => {
            w.u8(13);
            w.compact_id(session_id);
            w.compact_id(peer_user_id);
            w.str(reason);
        }
        ServerPacket::Pong => w.u8(14),
    }
}

fn decode_server_packet(r: &mut Reader<'_>) -> Result<ServerPacket> {
    match r.u8()? {
        1 => {
            let user = decode_user_profile(r)?;
            let stun_port = r.u16()?;
            let stun_alt_port = match r.u8()? {
                0 => None,
                1 => Some(r.u16()?),
                other => return Err(BinaryCodecError::InvalidTag(other)),
            };
            Ok(ServerPacket::AuthOk {
                user,
                stun_port,
                stun_alt_port,
            })
        }
        2 => Ok(ServerPacket::AuthError { message: r.str()? }),
        3 => Ok(ServerPacket::Error { message: r.str()? }),
        4 => Ok(ServerPacket::StateSynced {
            me: decode_user_profile(r)?,
            friends: r.vec(decode_friend_info)?,
            friend_requests: r.vec(decode_friend_request)?,
            conversations: r.vec(decode_conversation)?,
        }),
        5 => Ok(ServerPacket::SearchResults {
            query: r.str()?,
            users: r.vec(decode_user_profile)?,
        }),
        6 => Ok(ServerPacket::FriendRequestCreated {
            request: decode_friend_request(r)?,
        }),
        7 => {
            let request = decode_friend_request(r)?;
            let new_friend = match r.u8()? {
                0 => None,
                1 => Some(decode_friend_info(r)?),
                other => return Err(BinaryCodecError::InvalidTag(other)),
            };
            Ok(ServerPacket::FriendRequestUpdated {
                request,
                new_friend,
            })
        }
        8 => Ok(ServerPacket::PresenceChanged {
            user_id: r.compact_id()?,
            online: r.bool()?,
        }),
        9 => Ok(ServerPacket::HistoryLoaded {
            peer_user_id: r.compact_id()?,
            messages: r.vec(decode_chat_message)?,
        }),
        10 => Ok(ServerPacket::MessageDelivered {
            client_msg_id: r.opt_compact_id()?,
            message: decode_chat_message(r)?,
        }),
        11 => Ok(ServerPacket::P2pIncomingOffer {
            session_id: r.compact_id()?,
            from_user_id: r.compact_id()?,
            purpose: decode_p2p_purpose(r)?,
            candidates: r.vec(decode_candidate)?,
            cert_sha256: r.compact_sha256()?,
            nat_type: decode_nat_type(r)?,
        }),
        12 => Ok(ServerPacket::P2pPeerAnswer {
            session_id: r.compact_id()?,
            from_user_id: r.compact_id()?,
            candidates: r.vec(decode_candidate)?,
            cert_sha256: r.compact_sha256()?,
            nat_type: decode_nat_type(r)?,
        }),
        13 => Ok(ServerPacket::P2pSignalingFailed {
            session_id: r.compact_id()?,
            peer_user_id: r.compact_id()?,
            reason: r.str()?,
        }),
        14 => Ok(ServerPacket::Pong),
        other => Err(BinaryCodecError::InvalidTag(other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_user(name: &str) -> UserProfile {
        UserProfile {
            id: Uuid::new_v4().to_string(),
            username: name.to_string(),
            nickname: format!("昵称_{name}"),
            avatar_color: 0x07C160,
            signature: "普通消息走加密TCP，大文件自动P2P打洞直连".to_string(),
            online: true,
        }
    }

    #[test]
    fn roundtrip_all_client_and_server_packets_and_save_bandwidth() {
        let alice = sample_user("alice");
        let bob = sample_user("bob");
        let sha = "a".repeat(64);
        let cands = vec![
            CandidateAddr {
                addr: "198.51.100.12:41234".parse().unwrap(),
                kind: CandidateKind::ServerReflexive,
            },
            CandidateAddr {
                addr: "[::1]:55555".parse().unwrap(),
                kind: CandidateKind::Loopback,
            },
        ];

        let client_packets = vec![
            ClientPacket::Register {
                username: "alice".into(),
                nickname: "小爱".into(),
                password: "secret".into(),
                invite_code: "CP2P-7F3A-9C2E".into(),
            },
            ClientPacket::Login {
                username: "alice".into(),
                password: "secret".into(),
            },
            ClientPacket::SyncState,
            ClientPacket::SearchUsers { query: "bo".into() },
            ClientPacket::SendFriendRequest {
                to_user_id: bob.id.clone(),
                greeting: "你好".into(),
            },
            ClientPacket::RespondFriendRequest {
                request_id: Uuid::new_v4().to_string(),
                accept: true,
            },
            ClientPacket::LoadHistory {
                peer_user_id: bob.id.clone(),
                limit: 100,
            },
            ClientPacket::MarkRead {
                peer_user_id: bob.id.clone(),
            },
            ClientPacket::SendTextMessage {
                client_msg_id: Uuid::new_v4().to_string(),
                to_user_id: bob.id.clone(),
                content: "晚上一起吃饭吗？".into(),
            },
            ClientPacket::P2pOffer {
                session_id: Uuid::new_v4().to_string(),
                to_user_id: bob.id.clone(),
                purpose: P2pPurpose::FileTransfer {
                    transfer_id: Uuid::new_v4().to_string(),
                    file_name: "movie.mkv".into(),
                    file_size: 4_294_967_296,
                    file_sha256: String::new(),
                },
                candidates: cands.clone(),
                cert_sha256: sha.clone(),
                nat_type: NatType::SymmetricSequential { delta: -3 },
            },
            ClientPacket::P2pAnswer {
                session_id: Uuid::new_v4().to_string(),
                to_user_id: alice.id.clone(),
                candidates: cands.clone(),
                cert_sha256: sha.clone(),
                nat_type: NatType::SymmetricRandom,
            },
            ClientPacket::P2pAbort {
                session_id: Uuid::new_v4().to_string(),
                to_user_id: bob.id.clone(),
                reason: "cancelled".into(),
            },
            ClientPacket::Ping,
        ];

        for pkt in &client_packets {
            let bin = pkt.encode_binary();
            let decoded = ClientPacket::decode_binary(&bin).unwrap();
            assert_eq!(serde_json::to_value(pkt).unwrap(), serde_json::to_value(&decoded).unwrap());
        }
        assert_eq!(ClientPacket::Ping.encode_binary().len(), 1);

        let msg = ChatMessage {
            id: Uuid::new_v4().to_string(),
            from_user_id: alice.id.clone(),
            to_user_id: bob.id.clone(),
            content: "晚上一起吃饭吗？".into(),
            created_at_ms: 1_798_505_000_000,
        };
        let delivered = ServerPacket::MessageDelivered {
            client_msg_id: Some(Uuid::new_v4().to_string()),
            message: msg.clone(),
        };
        let bin_len = delivered.encode_binary().len();
        let json_len = serde_json::to_vec(&delivered).unwrap().len();
        assert!(
            bin_len * 2 < json_len,
            "binary packet ({bin_len}B) should be <50% of JSON size ({json_len}B)"
        );

        let req = FriendRequestItem {
            id: Uuid::new_v4().to_string(),
            from_user: alice.clone(),
            to_user: bob.clone(),
            greeting: "加个好友".into(),
            status: FriendRequestStatus::Pending,
            created_at_ms: 1_798_505_000_123,
        };
        let friend = FriendInfo {
            user: bob.clone(),
            remark: Some("老铁".into()),
            added_at_ms: 1_798_505_000_456,
        };
        let conv = ConversationSummary {
            peer: bob.clone(),
            last_message: Some("晚上一起吃饭吗？".into()),
            last_message_at_ms: Some(1_798_505_000_000),
            unread_count: 3,
        };

        let server_packets = vec![
            ServerPacket::AuthOk {
                user: alice.clone(),
                stun_port: 9001,
                stun_alt_port: Some(9002),
            },
            ServerPacket::AuthError {
                message: "密码错误".into(),
            },
            ServerPacket::Error {
                message: "操作失败".into(),
            },
            ServerPacket::StateSynced {
                me: alice.clone(),
                friends: vec![friend.clone()],
                friend_requests: vec![req.clone()],
                conversations: vec![conv],
            },
            ServerPacket::SearchResults {
                query: "bob".into(),
                users: vec![bob.clone()],
            },
            ServerPacket::FriendRequestCreated {
                request: req.clone(),
            },
            ServerPacket::FriendRequestUpdated {
                request: req,
                new_friend: Some(friend),
            },
            ServerPacket::PresenceChanged {
                user_id: bob.id.clone(),
                online: false,
            },
            ServerPacket::HistoryLoaded {
                peer_user_id: bob.id.clone(),
                messages: vec![msg],
            },
            delivered,
            ServerPacket::P2pIncomingOffer {
                session_id: Uuid::new_v4().to_string(),
                from_user_id: alice.id.clone(),
                purpose: P2pPurpose::ConnectivityProbe,
                candidates: cands.clone(),
                cert_sha256: sha.clone(),
                nat_type: NatType::Cone,
            },
            ServerPacket::P2pPeerAnswer {
                session_id: Uuid::new_v4().to_string(),
                from_user_id: bob.id.clone(),
                candidates: cands,
                cert_sha256: sha,
                nat_type: NatType::Unknown,
            },
            ServerPacket::P2pSignalingFailed {
                session_id: Uuid::new_v4().to_string(),
                peer_user_id: bob.id.clone(),
                reason: "offline".into(),
            },
            ServerPacket::Pong,
        ];

        for pkt in &server_packets {
            let bin = pkt.encode_binary();
            let decoded = ServerPacket::decode_binary(&bin).unwrap();
            assert_eq!(serde_json::to_value(pkt).unwrap(), serde_json::to_value(&decoded).unwrap());
        }
        assert_eq!(ServerPacket::Pong.encode_binary().len(), 1);
    }
}
