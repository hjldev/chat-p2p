use crate::db::Database;
use chat_protocol::ServerPacket;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{RwLock, broadcast, mpsc};

pub type ClientTx = mpsc::UnboundedSender<ServerPacket>;

const ONE_HOUR: Duration = Duration::from_secs(3600);
const ONE_DAY: Duration = Duration::from_secs(86_400);
const TEN_MINS: Duration = Duration::from_secs(600);
const ONE_MIN: Duration = Duration::from_secs(60);

const MAX_FAILED_REG_PER_10M: usize = 10;
const MAX_FAILED_LOGIN_PER_10M: usize = 15;
const MAX_GLOBAL_REG_PER_MIN: usize = 30;
const MAX_TRACKED_IPS: usize = 10_000;

/// Anti-abuse & access control policy for account registration and login.
#[derive(Debug, Clone)]
pub struct RegisterPolicy {
    /// Completely disable new account registrations (existing users can still log in).
    pub disable_register: bool,
    /// Optional static invite code (`--invite-code <CODE>`). Setting this automatically requires an invite code.
    pub static_invite_code: Option<String>,
    /// Require either `static_invite_code` or an unused one-time DB invite code (`--require-invite`).
    pub require_invite_code: bool,
    /// Max successful registrations per source IP per hour (`0` = unlimited).
    pub reg_limit_per_hour: usize,
    /// Max successful registrations per source IP per 24 hours (`0` = unlimited).
    pub reg_limit_per_day: usize,
    /// Optional hard cap on total registered users on this server.
    pub max_users: Option<usize>,
}

impl Default for RegisterPolicy {
    fn default() -> Self {
        Self {
            disable_register: false,
            static_invite_code: None,
            require_invite_code: false,
            reg_limit_per_hour: 3,
            reg_limit_per_day: 8,
            max_users: None,
        }
    }
}

impl RegisterPolicy {
    pub fn invite_required(&self) -> bool {
        self.require_invite_code
            || self
                .static_invite_code
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
    }
}

#[derive(Default)]
struct RateLimitTables {
    reg_success_by_ip: HashMap<IpAddr, VecDeque<Instant>>,
    reg_fail_by_ip: HashMap<IpAddr, VecDeque<Instant>>,
    login_fail_by_ip: HashMap<IpAddr, VecDeque<Instant>>,
    global_reg_success: VecDeque<Instant>,
}

impl RateLimitTables {
    fn prune_queue(q: &mut VecDeque<Instant>, now: Instant, window: Duration) {
        while let Some(&ts) = q.front() {
            if now.saturating_duration_since(ts) > window {
                q.pop_front();
            } else {
                break;
            }
        }
    }

    fn prune_map_if_large(map: &mut HashMap<IpAddr, VecDeque<Instant>>, now: Instant, window: Duration) {
        if map.len() > MAX_TRACKED_IPS {
            map.retain(|_, q| {
                Self::prune_queue(q, now, window);
                !q.is_empty()
            });
        }
    }
}

/// Sliding-window per-IP & global rate limiter protecting registration and login.
#[derive(Clone, Default)]
pub struct AuthRateLimiter {
    tables: Arc<Mutex<RateLimitTables>>,
}

impl AuthRateLimiter {
    /// Check whether `ip` is currently permitted to attempt registration.
    pub fn check_register_allowed(&self, ip: IpAddr, policy: &RegisterPolicy) -> Result<(), String> {
        let now = Instant::now();
        let mut t = self.tables.lock().unwrap();

        // 1. Protect against brute-forcing invite codes / probing usernames.
        if let Some(fails) = t.reg_fail_by_ip.get_mut(&ip) {
            RateLimitTables::prune_queue(fails, now, TEN_MINS);
            if fails.len() >= MAX_FAILED_REG_PER_10M {
                return Err("注册失败次数过多，请 10 分钟后再试".to_string());
            }
        }

        // 2. Global registration burst cap against distributed botnets.
        RateLimitTables::prune_queue(&mut t.global_reg_success, now, ONE_MIN);
        if t.global_reg_success.len() >= MAX_GLOBAL_REG_PER_MIN {
            return Err("当前服务器注册请求过多，请稍后再试".to_string());
        }

        // 3. Per-IP sliding window limits (hourly & daily).
        if let Some(successes) = t.reg_success_by_ip.get_mut(&ip) {
            RateLimitTables::prune_queue(successes, now, ONE_DAY);
            if policy.reg_limit_per_day > 0 && successes.len() >= policy.reg_limit_per_day {
                return Err(format!(
                    "当前 IP 今日注册账号数量已达上限（24 小时内最多 {} 个）",
                    policy.reg_limit_per_day
                ));
            }
            if policy.reg_limit_per_hour > 0 {
                let last_hour = successes
                    .iter()
                    .filter(|&&ts| now.saturating_duration_since(ts) <= ONE_HOUR)
                    .count();
                if last_hour >= policy.reg_limit_per_hour {
                    return Err(format!(
                        "当前 IP 注册过于频繁（每小时最多 {} 个账号），请稍后再试",
                        policy.reg_limit_per_hour
                    ));
                }
            }
        }

        Ok(())
    }

    pub fn record_register_success(&self, ip: IpAddr) {
        let now = Instant::now();
        let mut t = self.tables.lock().unwrap();
        RateLimitTables::prune_map_if_large(&mut t.reg_success_by_ip, now, ONE_DAY);
        let q = t.reg_success_by_ip.entry(ip).or_default();
        RateLimitTables::prune_queue(q, now, ONE_DAY);
        q.push_back(now);
        t.global_reg_success.push_back(now);
    }

    pub fn record_register_failure(&self, ip: IpAddr) {
        let now = Instant::now();
        let mut t = self.tables.lock().unwrap();
        RateLimitTables::prune_map_if_large(&mut t.reg_fail_by_ip, now, TEN_MINS);
        let q = t.reg_fail_by_ip.entry(ip).or_default();
        RateLimitTables::prune_queue(q, now, TEN_MINS);
        q.push_back(now);
    }

    pub fn check_login_allowed(&self, ip: IpAddr) -> Result<(), String> {
        let now = Instant::now();
        let mut t = self.tables.lock().unwrap();
        if let Some(fails) = t.login_fail_by_ip.get_mut(&ip) {
            RateLimitTables::prune_queue(fails, now, TEN_MINS);
            if fails.len() >= MAX_FAILED_LOGIN_PER_10M {
                return Err("登录密码错误次数过多，请 10 分钟后再试".to_string());
            }
        }
        Ok(())
    }

    pub fn record_login_failure(&self, ip: IpAddr) {
        let now = Instant::now();
        let mut t = self.tables.lock().unwrap();
        RateLimitTables::prune_map_if_large(&mut t.login_fail_by_ip, now, TEN_MINS);
        let q = t.login_fail_by_ip.entry(ip).or_default();
        RateLimitTables::prune_queue(q, now, TEN_MINS);
        q.push_back(now);
    }
}

#[derive(Clone)]
pub struct AppState {
    pub db: Arc<Database>,
    pub stun_port: u16,
    pub stun_alt_port: Option<u16>,
    pub policy: RegisterPolicy,
    pub rate_limiter: AuthRateLimiter,
    /// Online users keyed by `user_id` -> `(conn_id, tx)` so re-logins replace stale handles cleanly.
    online: Arc<RwLock<HashMap<String, (u64, ClientTx)>>>,
    /// Broadcast signal fired on server shutdown to promptly close active encrypted TCP streams.
    pub shutdown_tx: broadcast::Sender<()>,
}

impl AppState {
    pub fn new(
        db: Database,
        stun_port: u16,
        stun_alt_port: Option<u16>,
        policy: RegisterPolicy,
    ) -> Self {
        let (shutdown_tx, _) = broadcast::channel(4);
        Self {
            db: Arc::new(db),
            stun_port,
            stun_alt_port,
            policy,
            rate_limiter: AuthRateLimiter::default(),
            online: Arc::new(RwLock::new(HashMap::new())),
            shutdown_tx,
        }
    }

    pub async fn register_online(&self, user_id: String, conn_id: u64, tx: ClientTx) {
        self.online.write().await.insert(user_id, (conn_id, tx));
    }

    /// Remove user from online table only if `conn_id` still owns the slot.
    /// Returns true if the user actually went offline.
    pub async fn unregister_online(&self, user_id: &str, conn_id: u64) -> bool {
        let mut guard = self.online.write().await;
        if let Some((current_id, _)) = guard.get(user_id) {
            if *current_id == conn_id {
                guard.remove(user_id);
                return true;
            }
        }
        false
    }

    pub async fn online_user_ids(&self) -> HashSet<String> {
        self.online.read().await.keys().cloned().collect()
    }

    pub async fn is_online(&self, user_id: &str) -> bool {
        self.online.read().await.contains_key(user_id)
    }

    pub async fn send_to_user(&self, user_id: &str, packet: ServerPacket) -> bool {
        if let Some((_, tx)) = self.online.read().await.get(user_id) {
            tx.send(packet).is_ok()
        } else {
            false
        }
    }

    pub async fn broadcast_presence(&self, user_id: &str, online: bool) {
        if let Ok(friend_ids) = self.db.list_friend_ids(user_id) {
            let map = self.online.read().await;
            for fid in friend_ids {
                if let Some((_, tx)) = map.get(&fid) {
                    let _ = tx.send(ServerPacket::PresenceChanged {
                        user_id: user_id.to_string(),
                        online,
                    });
                }
            }
        }
    }
}
