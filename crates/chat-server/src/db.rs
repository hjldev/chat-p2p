use anyhow::{Context, Result, anyhow};
use chat_protocol::{
    ChatMessage, ConversationSummary, FriendInfo, FriendRequestItem, FriendRequestStatus,
    UserProfile,
};
use chrono::Utc;
use ring::pbkdf2;
use rusqlite::{Connection, OptionalExtension, params};
use std::collections::HashSet;
use std::num::NonZeroU32;
use std::path::Path;
use std::sync::Mutex;
use uuid::Uuid;

const PBKDF2_ITERS: u32 = 50_000;
const AVATAR_COLORS: &[u32] = &[
    0x07C160, // WeChat Green
    0x2782D7, // Calm Blue
    0xFA9D3B, // Warm Amber
    0xEE6666, // Coral Red
    0x7B61FF, // Indigo Purple
    0x00A870, // Jade
    0xE67E22, // Tangerine
    0x16A085, // Teal
];

pub struct Database {
    conn: Mutex<Connection>,
}

impl Database {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(path)
            .with_context(|| format!("open SQLite database at {}", path.display()))?;
        conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;")?;
        let db = Self {
            conn: Mutex::new(conn),
        };
        db.init_schema()?;
        Ok(db)
    }

    fn init_schema(&self) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY,
                username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                nickname TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                password_salt TEXT NOT NULL,
                avatar_color INTEGER NOT NULL,
                signature TEXT NOT NULL DEFAULT '这个人很懒，什么都没留下',
                created_at_ms INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS friend_requests (
                id TEXT PRIMARY KEY,
                from_user_id TEXT NOT NULL REFERENCES users(id),
                to_user_id TEXT NOT NULL REFERENCES users(id),
                greeting TEXT NOT NULL,
                status TEXT NOT NULL,
                created_at_ms INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS friendships (
                user_id TEXT NOT NULL REFERENCES users(id),
                friend_id TEXT NOT NULL REFERENCES users(id),
                remark TEXT,
                created_at_ms INTEGER NOT NULL,
                PRIMARY KEY (user_id, friend_id)
            );

            CREATE TABLE IF NOT EXISTS messages (
                id TEXT PRIMARY KEY,
                from_user_id TEXT NOT NULL REFERENCES users(id),
                to_user_id TEXT NOT NULL REFERENCES users(id),
                content TEXT NOT NULL,
                created_at_ms INTEGER NOT NULL,
                is_read INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS invite_codes (
                code TEXT PRIMARY KEY COLLATE NOCASE,
                created_at_ms INTEGER NOT NULL,
                used_by_user_id TEXT,
                used_at_ms INTEGER
            );

            CREATE INDEX IF NOT EXISTS idx_messages_pair
                ON messages(from_user_id, to_user_id, created_at_ms);
            CREATE INDEX IF NOT EXISTS idx_messages_to_unread
                ON messages(to_user_id, is_read);
            CREATE INDEX IF NOT EXISTS idx_friend_requests_users
                ON friend_requests(from_user_id, to_user_id, status);
            "#,
        )?;
        Ok(())
    }

    /// Generate `count` cryptographically random one-time invite codes (e.g. `CP2P-7F3A-9C2E`)
    /// and persist them in SQLite.
    pub fn generate_invite_codes(&self, count: usize) -> Result<Vec<String>> {
        const ALPHABET: &[u8] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
        let now = Utc::now().timestamp_millis();
        let conn = self.conn.lock().unwrap();
        let mut codes = Vec::with_capacity(count);
        for _ in 0..count {
            loop {
                let mut raw = [0u8; 8];
                rand::fill(&mut raw);
                let mut chars = [0u8; 8];
                for i in 0..8 {
                    chars[i] = ALPHABET[(raw[i] as usize) % ALPHABET.len()];
                }
                let code = format!(
                    "CP2P-{}-{}",
                    std::str::from_utf8(&chars[0..4]).unwrap(),
                    std::str::from_utf8(&chars[4..8]).unwrap()
                );
                let inserted = conn.execute(
                    "INSERT OR IGNORE INTO invite_codes (code, created_at_ms) VALUES (?1, ?2)",
                    params![code, now],
                )?;
                if inserted == 1 {
                    codes.push(code);
                    break;
                }
            }
        }
        Ok(codes)
    }

    /// Return `(unused_codes, used_count)` for administration inspection.
    pub fn list_invite_codes(&self) -> Result<(Vec<String>, usize)> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT code FROM invite_codes WHERE used_by_user_id IS NULL ORDER BY created_at_ms ASC",
        )?;
        let unused = stmt
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let used: i64 = conn.query_row(
            "SELECT COUNT(*) FROM invite_codes WHERE used_by_user_id IS NOT NULL",
            [],
            |r| r.get(0),
        )?;
        Ok((unused, used.max(0) as usize))
    }

    /// Register a new user with optional static or one-time DB invite code enforcement and user cap.
    #[allow(clippy::too_many_arguments)]
    pub fn register_user_with_invite(
        &self,
        username: &str,
        nickname: &str,
        password: &str,
        invite_code: &str,
        static_invite_code: Option<&str>,
        require_invite: bool,
        max_users: Option<usize>,
    ) -> Result<UserProfile> {
        let username = username.trim();
        let nickname = nickname.trim();
        let invite_code = invite_code.trim();
        if username.len() < 2 || username.len() > 32 {
            return Err(anyhow!("微信号/用户名长度需在 2~32 个字符之间"));
        }
        if !username
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            return Err(anyhow!("微信号/用户名仅支持字母、数字、下划线或短横线"));
        }
        if nickname.is_empty() || nickname.chars().count() > 24 {
            return Err(anyhow!("昵称不能为空且不超过 24 个字符"));
        }
        if password.len() < 4 {
            return Err(anyhow!("密码长度至少为 4 位"));
        }

        let matched_static = static_invite_code
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_some_and(|expected| constant_time_eq(expected.as_bytes(), invite_code.as_bytes()));
        let must_consume_db_invite = require_invite && !matched_static;
        if must_consume_db_invite && invite_code.is_empty() {
            return Err(anyhow!("服务器已开启邀请码注册，请输入有效邀请码"));
        }

        // Cheap pre-checks before running 50,000-iteration PBKDF2 so invalid requests burn ~0 CPU.
        {
            let conn = self.conn.lock().unwrap();
            if let Some(limit) = max_users {
                let total: i64 = conn.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))?;
                if total as usize >= limit {
                    return Err(anyhow!("服务器注册人数已达上限（{} 人），暂不开放新注册", limit));
                }
            }
            if must_consume_db_invite {
                let valid_code: Option<String> = conn
                    .query_row(
                        "SELECT code FROM invite_codes WHERE code = ?1 AND used_by_user_id IS NULL",
                        params![invite_code],
                        |r| r.get(0),
                    )
                    .optional()?;
                if valid_code.is_none() {
                    return Err(anyhow!("邀请码无效或已被使用"));
                }
            }
            let exists: Option<String> = conn
                .query_row(
                    "SELECT id FROM users WHERE username = ?1",
                    params![username],
                    |r| r.get(0),
                )
                .optional()?;
            if exists.is_some() {
                return Err(anyhow!("该微信号/用户名已被注册"));
            }
        }

        // Compute salted PBKDF2 outside the DB mutex lock.
        let mut salt = [0u8; 16];
        rand::fill(&mut salt);
        let hash = hash_password(password, &salt);
        let id = Uuid::new_v4().to_string();
        let color_idx = (salt[0] as usize) % AVATAR_COLORS.len();
        let avatar_color = AVATAR_COLORS[color_idx];
        let now = Utc::now().timestamp_millis();

        // Atomically verify constraints, consume one-time invite code (if any), and insert user.
        let conn = self.conn.lock().unwrap();
        let tx = conn.unchecked_transaction()?;
        if let Some(limit) = max_users {
            let total: i64 = tx.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))?;
            if total as usize >= limit {
                return Err(anyhow!("服务器注册人数已达上限（{} 人），暂不开放新注册", limit));
            }
        }
        let exists: Option<String> = tx
            .query_row(
                "SELECT id FROM users WHERE username = ?1",
                params![username],
                |r| r.get(0),
            )
            .optional()?;
        if exists.is_some() {
            return Err(anyhow!("该微信号/用户名已被注册"));
        }
        if must_consume_db_invite {
            let updated = tx.execute(
                "UPDATE invite_codes SET used_by_user_id = ?1, used_at_ms = ?2 WHERE code = ?3 AND used_by_user_id IS NULL",
                params![id, now, invite_code],
            )?;
            if updated == 0 {
                return Err(anyhow!("邀请码无效或已被使用"));
            }
        }

        tx.execute(
            "INSERT INTO users (id, username, nickname, password_hash, password_salt, avatar_color, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                id,
                username,
                nickname,
                hex::encode(hash),
                hex::encode(salt),
                avatar_color as i64,
                now
            ],
        )?;
        tx.commit()?;

        Ok(UserProfile {
            id,
            username: username.to_string(),
            nickname: nickname.to_string(),
            avatar_color,
            signature: "这个人很懒，什么都没留下".to_string(),
            online: true,
        })
    }

    pub fn authenticate_user(&self, username: &str, password: &str) -> Result<UserProfile> {
        let username = username.trim();
        let conn = self.conn.lock().unwrap();
        let row: Option<(String, String, String, String, String, i64, String)> = conn
            .query_row(
                "SELECT id, username, nickname, password_hash, password_salt, avatar_color, signature
                 FROM users WHERE username = ?1",
                params![username],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                    ))
                },
            )
            .optional()?;

        let Some((id, uname, nickname, stored_hash_hex, salt_hex, avatar_color, signature)) = row
        else {
            return Err(anyhow!("账号不存在或密码错误"));
        };

        let salt = hex::decode(salt_hex).context("decode password salt")?;
        let expected_hash = hex::decode(stored_hash_hex).context("decode password hash")?;
        if verify_password(password, &salt, &expected_hash) {
            Ok(UserProfile {
                id,
                username: uname,
                nickname,
                avatar_color: avatar_color as u32,
                signature,
                online: true,
            })
        } else {
            Err(anyhow!("账号不存在或密码错误"))
        }
    }

    pub fn get_user_profile(
        &self,
        user_id: &str,
        online_users: &HashSet<String>,
    ) -> Result<Option<UserProfile>> {
        let conn = self.conn.lock().unwrap();
        get_user_profile_inner(&conn, user_id, online_users)
    }

    pub fn search_users(
        &self,
        requester_id: &str,
        query: &str,
        online_users: &HashSet<String>,
    ) -> Result<Vec<UserProfile>> {
        let q = query.trim();
        let conn = self.conn.lock().unwrap();
        let pattern = format!("%{q}%");
        let mut stmt = if q.is_empty() {
            conn.prepare(
                "SELECT id, username, nickname, avatar_color, signature
                 FROM users WHERE id != ?1 ORDER BY created_at_ms DESC LIMIT 20",
            )?
        } else {
            conn.prepare(
                "SELECT id, username, nickname, avatar_color, signature
                 FROM users
                 WHERE id != ?1 AND (username LIKE ?2 OR nickname LIKE ?2)
                 ORDER BY CASE WHEN lower(username) = lower(?3) THEN 0 ELSE 1 END, nickname ASC
                 LIMIT 20",
            )?
        };

        let rows = if q.is_empty() {
            stmt.query_map(params![requester_id], |r| {
                row_to_profile(r, online_users)
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?
        } else {
            stmt.query_map(params![requester_id, pattern, q], |r| {
                row_to_profile(r, online_users)
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?
        };

        Ok(rows)
    }

    pub fn are_friends(&self, a: &str, b: &str) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        let exists: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM friendships WHERE user_id = ?1 AND friend_id = ?2",
                params![a, b],
                |r| r.get(0),
            )
            .optional()?;
        Ok(exists.is_some())
    }

    pub fn list_friends(
        &self,
        user_id: &str,
        online_users: &HashSet<String>,
    ) -> Result<Vec<FriendInfo>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT u.id, u.username, u.nickname, u.avatar_color, u.signature, f.remark, f.created_at_ms
             FROM friendships f
             JOIN users u ON u.id = f.friend_id
             WHERE f.user_id = ?1
             ORDER BY u.nickname ASC",
        )?;
        let friends = stmt
            .query_map(params![user_id], |r| {
                let uid: String = r.get(0)?;
                let profile = UserProfile {
                    online: online_users.contains(&uid),
                    id: uid,
                    username: r.get(1)?,
                    nickname: r.get(2)?,
                    avatar_color: r.get::<_, i64>(3)? as u32,
                    signature: r.get(4)?,
                };
                Ok(FriendInfo {
                    user: profile,
                    remark: r.get(5)?,
                    added_at_ms: r.get(6)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(friends)
    }

    pub fn list_friend_ids(&self, user_id: &str) -> Result<Vec<String>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT friend_id FROM friendships WHERE user_id = ?1")?;
        let ids = stmt
            .query_map(params![user_id], |r| r.get(0))?
            .collect::<std::result::Result<Vec<String>, _>>()?;
        Ok(ids)
    }

    pub fn create_friend_request(
        &self,
        from_user_id: &str,
        to_user_id: &str,
        greeting: &str,
        online_users: &HashSet<String>,
    ) -> Result<(FriendRequestItem, Option<(FriendInfo, FriendInfo, ChatMessage)>)> {
        if from_user_id == to_user_id {
            return Err(anyhow!("不能添加自己为好友"));
        }
        let conn = self.conn.lock().unwrap();
        let from_user = get_user_profile_inner(&conn, from_user_id, online_users)?
            .ok_or_else(|| anyhow!("当前用户不存在"))?;
        let to_user = get_user_profile_inner(&conn, to_user_id, online_users)?
            .ok_or_else(|| anyhow!("目标用户不存在"))?;

        let already: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM friendships WHERE user_id = ?1 AND friend_id = ?2",
                params![from_user_id, to_user_id],
                |r| r.get(0),
            )
            .optional()?;
        if already.is_some() {
            return Err(anyhow!("你们已经是好友了"));
        }

        // Check if target already sent us a pending request -> auto-accept both ways!
        let reverse_req: Option<(String, String, i64)> = conn
            .query_row(
                "SELECT id, greeting, created_at_ms FROM friend_requests
                 WHERE from_user_id = ?1 AND to_user_id = ?2 AND status = 'pending'",
                params![to_user_id, from_user_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;

        let now = Utc::now().timestamp_millis();
        if let Some((rev_id, rev_greeting, rev_created)) = reverse_req {
            conn.execute(
                "UPDATE friend_requests SET status = 'accepted' WHERE id = ?1",
                params![rev_id],
            )?;
            let (f_for_from, f_for_to, welcome) =
                establish_friendship_inner(&conn, &from_user, &to_user, now)?;
            let item = FriendRequestItem {
                id: rev_id,
                from_user: to_user,
                to_user: from_user,
                greeting: rev_greeting,
                status: FriendRequestStatus::Accepted,
                created_at_ms: rev_created,
            };
            return Ok((item, Some((f_for_from, f_for_to, welcome))));
        }

        let dup: Option<String> = conn
            .query_row(
                "SELECT id FROM friend_requests
                 WHERE from_user_id = ?1 AND to_user_id = ?2 AND status = 'pending'",
                params![from_user_id, to_user_id],
                |r| r.get(0),
            )
            .optional()?;
        if dup.is_some() {
            return Err(anyhow!("已发送过好友申请，请等待对方通过"));
        }

        let id = Uuid::new_v4().to_string();
        let greeting_clean = if greeting.trim().is_empty() {
            format!("我是 {}，请求添加你为好友", from_user.nickname)
        } else {
            greeting.trim().chars().take(120).collect()
        };

        conn.execute(
            "INSERT INTO friend_requests (id, from_user_id, to_user_id, greeting, status, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, 'pending', ?5)",
            params![id, from_user_id, to_user_id, greeting_clean, now],
        )?;

        Ok((
            FriendRequestItem {
                id,
                from_user,
                to_user,
                greeting: greeting_clean,
                status: FriendRequestStatus::Pending,
                created_at_ms: now,
            },
            None,
        ))
    }

    pub fn respond_friend_request(
        &self,
        responder_id: &str,
        request_id: &str,
        accept: bool,
        online_users: &HashSet<String>,
    ) -> Result<(FriendRequestItem, Option<(FriendInfo, FriendInfo, ChatMessage)>)> {
        let conn = self.conn.lock().unwrap();
        let row: Option<(String, String, String, String, i64)> = conn
            .query_row(
                "SELECT from_user_id, to_user_id, greeting, status, created_at_ms
                 FROM friend_requests WHERE id = ?1",
                params![request_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?;

        let Some((from_id, to_id, greeting, status_str, created_at_ms)) = row else {
            return Err(anyhow!("好友申请不存在"));
        };
        if to_id != responder_id {
            return Err(anyhow!("无权处理他人的好友申请"));
        }
        if status_str != "pending" {
            return Err(anyhow!("该好友申请已被处理"));
        }

        let new_status = if accept {
            FriendRequestStatus::Accepted
        } else {
            FriendRequestStatus::Rejected
        };
        let new_status_str = if accept { "accepted" } else { "rejected" };
        conn.execute(
            "UPDATE friend_requests SET status = ?1 WHERE id = ?2",
            params![new_status_str, request_id],
        )?;

        let from_user = get_user_profile_inner(&conn, &from_id, online_users)?
            .ok_or_else(|| anyhow!("申请方用户不存在"))?;
        let to_user = get_user_profile_inner(&conn, &to_id, online_users)?
            .ok_or_else(|| anyhow!("接收方用户不存在"))?;

        let extra = if accept {
            let now = Utc::now().timestamp_millis();
            Some(establish_friendship_inner(&conn, &from_user, &to_user, now)?)
        } else {
            None
        };

        Ok((
            FriendRequestItem {
                id: request_id.to_string(),
                from_user,
                to_user,
                greeting,
                status: new_status,
                created_at_ms,
            },
            extra,
        ))
    }

    pub fn list_friend_requests(
        &self,
        user_id: &str,
        online_users: &HashSet<String>,
    ) -> Result<Vec<FriendRequestItem>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, from_user_id, to_user_id, greeting, status, created_at_ms
             FROM friend_requests
             WHERE from_user_id = ?1 OR to_user_id = ?1
             ORDER BY created_at_ms DESC
             LIMIT 50",
        )?;
        let raw_rows: Vec<(String, String, String, String, String, i64)> = stmt
            .query_map(params![user_id], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;

        let mut items = Vec::with_capacity(raw_rows.len());
        for (id, from_id, to_id, greeting, status_str, created_at_ms) in raw_rows {
            let Some(from_user) = get_user_profile_inner(&conn, &from_id, online_users)? else {
                continue;
            };
            let Some(to_user) = get_user_profile_inner(&conn, &to_id, online_users)? else {
                continue;
            };
            let status = match status_str.as_str() {
                "accepted" => FriendRequestStatus::Accepted,
                "rejected" => FriendRequestStatus::Rejected,
                _ => FriendRequestStatus::Pending,
            };
            items.push(FriendRequestItem {
                id,
                from_user,
                to_user,
                greeting,
                status,
                created_at_ms,
            });
        }
        Ok(items)
    }

    pub fn insert_message(
        &self,
        from_user_id: &str,
        to_user_id: &str,
        content: &str,
    ) -> Result<ChatMessage> {
        let id = Uuid::new_v4().to_string();
        let now = Utc::now().timestamp_millis();
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO messages (id, from_user_id, to_user_id, content, created_at_ms, is_read)
             VALUES (?1, ?2, ?3, ?4, ?5, 0)",
            params![id, from_user_id, to_user_id, content, now],
        )?;
        Ok(ChatMessage {
            id,
            from_user_id: from_user_id.to_string(),
            to_user_id: to_user_id.to_string(),
            content: content.to_string(),
            created_at_ms: now,
        })
    }

    pub fn load_history(
        &self,
        user_a: &str,
        user_b: &str,
        limit: u32,
    ) -> Result<Vec<ChatMessage>> {
        let conn = self.conn.lock().unwrap();
        let limit = limit.clamp(1, 500) as i64;
        let mut stmt = conn.prepare(
            "SELECT id, from_user_id, to_user_id, content, created_at_ms
             FROM messages
             WHERE (from_user_id = ?1 AND to_user_id = ?2)
                OR (from_user_id = ?2 AND to_user_id = ?1)
             ORDER BY created_at_ms DESC
             LIMIT ?3",
        )?;
        let mut msgs = stmt
            .query_map(params![user_a, user_b, limit], |r| {
                Ok(ChatMessage {
                    id: r.get(0)?,
                    from_user_id: r.get(1)?,
                    to_user_id: r.get(2)?,
                    content: r.get(3)?,
                    created_at_ms: r.get(4)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        msgs.reverse();
        Ok(msgs)
    }

    pub fn mark_messages_read(&self, reader_id: &str, peer_id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE messages SET is_read = 1 WHERE from_user_id = ?1 AND to_user_id = ?2 AND is_read = 0",
            params![peer_id, reader_id],
        )?;
        Ok(())
    }

    pub fn list_conversations(
        &self,
        user_id: &str,
        online_users: &HashSet<String>,
    ) -> Result<Vec<ConversationSummary>> {
        let friends = self.list_friends(user_id, online_users)?;
        let conn = self.conn.lock().unwrap();
        let mut convs = Vec::with_capacity(friends.len());

        for friend in friends {
            let peer_id = &friend.user.id;
            let last: Option<(String, i64)> = conn
                .query_row(
                    "SELECT content, created_at_ms FROM messages
                     WHERE (from_user_id = ?1 AND to_user_id = ?2)
                        OR (from_user_id = ?2 AND to_user_id = ?1)
                     ORDER BY created_at_ms DESC LIMIT 1",
                    params![user_id, peer_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;

            let unread: i64 = conn.query_row(
                "SELECT COUNT(*) FROM messages
                 WHERE from_user_id = ?1 AND to_user_id = ?2 AND is_read = 0",
                params![peer_id, user_id],
                |r| r.get(0),
            )?;

            convs.push(ConversationSummary {
                peer: friend.user,
                last_message: last.as_ref().map(|(c, _)| c.clone()),
                last_message_at_ms: last.map(|(_, ts)| ts),
                unread_count: unread as u32,
            });
        }

        convs.sort_by(|a, b| {
            b.last_message_at_ms
                .unwrap_or(0)
                .cmp(&a.last_message_at_ms.unwrap_or(0))
        });
        Ok(convs)
    }
}

fn establish_friendship_inner(
    conn: &Connection,
    user_a: &UserProfile,
    user_b: &UserProfile,
    now: i64,
) -> Result<(FriendInfo, FriendInfo, ChatMessage)> {
    conn.execute(
        "INSERT OR IGNORE INTO friendships (user_id, friend_id, created_at_ms) VALUES (?1, ?2, ?3)",
        params![user_a.id, user_b.id, now],
    )?;
    conn.execute(
        "INSERT OR IGNORE INTO friendships (user_id, friend_id, created_at_ms) VALUES (?1, ?2, ?3)",
        params![user_b.id, user_a.id, now],
    )?;

    let welcome_id = Uuid::new_v4().to_string();
    let welcome_text = "我们已经是好友了，现在可以开始聊天了。".to_string();
    conn.execute(
        "INSERT INTO messages (id, from_user_id, to_user_id, content, created_at_ms, is_read)
         VALUES (?1, ?2, ?3, ?4, ?5, 0)",
        params![welcome_id, user_b.id, user_a.id, welcome_text, now],
    )?;

    let welcome = ChatMessage {
        id: welcome_id,
        from_user_id: user_b.id.clone(),
        to_user_id: user_a.id.clone(),
        content: welcome_text,
        created_at_ms: now,
    };

    let friend_for_a = FriendInfo {
        user: user_b.clone(),
        remark: None,
        added_at_ms: now,
    };
    let friend_for_b = FriendInfo {
        user: user_a.clone(),
        remark: None,
        added_at_ms: now,
    };

    Ok((friend_for_a, friend_for_b, welcome))
}

fn get_user_profile_inner(
    conn: &Connection,
    user_id: &str,
    online_users: &HashSet<String>,
) -> Result<Option<UserProfile>> {
    conn.query_row(
        "SELECT id, username, nickname, avatar_color, signature FROM users WHERE id = ?1",
        params![user_id],
        |r| row_to_profile(r, online_users),
    )
    .optional()
    .map_err(Into::into)
}

fn row_to_profile(
    r: &rusqlite::Row<'_>,
    online_users: &HashSet<String>,
) -> rusqlite::Result<UserProfile> {
    let id: String = r.get(0)?;
    Ok(UserProfile {
        online: online_users.contains(&id),
        id,
        username: r.get(1)?,
        nickname: r.get(2)?,
        avatar_color: r.get::<_, i64>(3)? as u32,
        signature: r.get(4)?,
    })
}

fn hash_password(password: &str, salt: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(PBKDF2_ITERS).unwrap(),
        salt,
        password.as_bytes(),
        &mut out,
    );
    out
}

fn verify_password(password: &str, salt: &[u8], expected: &[u8]) -> bool {
    pbkdf2::verify(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(PBKDF2_ITERS).unwrap(),
        salt,
        password.as_bytes(),
        expected,
    )
    .is_ok()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}
