use crate::db::Database;
use chat_protocol::ServerPacket;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use tokio::sync::{RwLock, broadcast, mpsc};

pub type ClientTx = mpsc::UnboundedSender<ServerPacket>;

#[derive(Clone)]
pub struct AppState {
    pub db: Arc<Database>,
    pub stun_port: u16,
    pub stun_alt_port: Option<u16>,
    /// Online users keyed by `user_id` -> `(conn_id, tx)` so re-logins replace stale handles cleanly.
    online: Arc<RwLock<HashMap<String, (u64, ClientTx)>>>,
    /// Broadcast signal fired on server shutdown to promptly close active encrypted TCP streams.
    pub shutdown_tx: broadcast::Sender<()>,
}

impl AppState {
    pub fn new(db: Database, stun_port: u16, stun_alt_port: Option<u16>) -> Self {
        let (shutdown_tx, _) = broadcast::channel(4);
        Self {
            db: Arc::new(db),
            stun_port,
            stun_alt_port,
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
