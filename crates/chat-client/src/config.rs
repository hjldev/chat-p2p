use chat_protocol::vault::{
    load_or_create_vault_key, open_local_secret, restrict_owner_only, seal_local_secret,
};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const DEFAULT_SERVER_ADDR: &str = "127.0.0.1:9000";
const MAX_RECENT_SERVERS: usize = 6;

fn default_server_addr() -> String {
    DEFAULT_SERVER_ADDR.to_string()
}

fn default_true() -> bool {
    true
}

/// Persisted user preferences for the GPUI chat client (saved as JSON in OS config dir).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClientConfig {
    /// Active / last-used server address (e.g. `127.0.0.1:9000` or `host:9000#<sha256>`).
    #[serde(default = "default_server_addr")]
    pub server_addr: String,
    /// Recently used server addresses (most recent first, deduplicated).
    #[serde(default)]
    pub recent_servers: Vec<String>,
    /// Last successfully logged-in username (for login form prefill & auto-login).
    #[serde(default)]
    pub last_username: Option<String>,
    /// Automatically log in on next launch using AEAD-encrypted saved credentials.
    #[serde(default = "default_true")]
    pub auto_login: bool,
    /// ChaCha20-Poly1305 encrypted password token (never stored in plaintext).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saved_password_enc: Option<String>,
    /// Enable desktop/in-app message notifications & taskbar/dock attention alerts.
    #[serde(default = "default_true")]
    pub notifications_enabled: bool,
    /// Play a subtle notification sound when new messages / file offers / friend requests arrive.
    #[serde(default = "default_true")]
    pub notification_sound: bool,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            server_addr: DEFAULT_SERVER_ADDR.to_string(),
            recent_servers: vec![DEFAULT_SERVER_ADDR.to_string()],
            last_username: None,
            auto_login: true,
            saved_password_enc: None,
            notifications_enabled: true,
            notification_sound: true,
        }
    }
}

impl ClientConfig {
    /// Standard per-user configuration file path across macOS / Linux / Windows.
    pub fn default_path() -> PathBuf {
        dirs::config_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("ChatP2P")
            .join("client_config.json")
    }

    fn vault_key_path(config_path: &Path) -> PathBuf {
        config_path.with_file_name(".vault.key")
    }

    /// Load persisted config from `path`, falling back cleanly to defaults if missing or invalid.
    pub fn load_from(path: &Path) -> Self {
        let Ok(raw) = std::fs::read_to_string(path) else {
            return Self::default();
        };
        let Ok(mut cfg) = serde_json::from_str::<Self>(&raw) else {
            return Self::default();
        };
        let trimmed = cfg.server_addr.trim().to_string();
        if trimmed.is_empty() {
            cfg.server_addr = DEFAULT_SERVER_ADDR.to_string();
        } else {
            cfg.server_addr = trimmed;
        }
        cfg.normalize_recent();
        cfg
    }

    /// Atomically persist configuration to `path` (creates parent directories as needed).
    pub fn save_to(&self, path: &Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let tmp_name = format!(
            "{}.{}.tmp",
            path.file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("client_config.json"),
            std::process::id()
        );
        let tmp_path = path.with_file_name(tmp_name);
        std::fs::write(&tmp_path, &json)?;
        restrict_owner_only(&tmp_path);
        // On Windows, `rename` may fail if destination already exists; fall back to direct write.
        if std::fs::rename(&tmp_path, path).is_err() {
            let _ = std::fs::remove_file(&tmp_path);
            std::fs::write(path, &json)?;
        }
        restrict_owner_only(path);
        Ok(())
    }

    /// Encrypt and store credentials for automatic login on future launches.
    pub fn save_credentials(
        &mut self,
        config_path: &Path,
        username: &str,
        password: &str,
    ) -> std::io::Result<()> {
        self.last_username = Some(username.to_string());
        if password.is_empty() {
            self.saved_password_enc = None;
            return Ok(());
        }
        let key_path = Self::vault_key_path(config_path);
        let key = load_or_create_vault_key(&key_path)?;
        self.saved_password_enc = Some(seal_local_secret(&key, password)?);
        Ok(())
    }

    /// Decrypt previously saved password if `auto_login` credentials are present and valid.
    pub fn load_saved_password(&self, config_path: &Path) -> Option<String> {
        let token = self.saved_password_enc.as_deref()?;
        let key_path = Self::vault_key_path(config_path);
        let key = load_or_create_vault_key(&key_path).ok()?;
        open_local_secret(&key, token).filter(|pw| !pw.is_empty())
    }

    /// Remove stored encrypted password (e.g. on explicit logout or disabling auto-login).
    pub fn clear_saved_password(&mut self) {
        self.saved_password_enc = None;
    }

    /// Record a server address as active and move it to the top of `recent_servers`.
    pub fn record_server(&mut self, addr: &str) {
        let trimmed = addr.trim();
        if trimmed.is_empty() {
            return;
        }
        self.server_addr = trimmed.to_string();
        self.recent_servers.retain(|s| s != trimmed);
        self.recent_servers.insert(0, trimmed.to_string());
        self.recent_servers.truncate(MAX_RECENT_SERVERS);
    }

    /// Remove a historical server address from `recent_servers`.
    pub fn remove_recent(&mut self, addr: &str) {
        self.recent_servers.retain(|s| s != addr);
    }

    fn normalize_recent(&mut self) {
        let mut deduped = Vec::with_capacity(MAX_RECENT_SERVERS);
        for item in std::iter::once(self.server_addr.as_str())
            .chain(self.recent_servers.iter().map(String::as_str))
        {
            let t = item.trim();
            if !t.is_empty() && !deduped.iter().any(|x| x == t) {
                deduped.push(t.to_string());
                if deduped.len() >= MAX_RECENT_SERVERS {
                    break;
                }
            }
        }
        self.recent_servers = deduped;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn config_saves_reloads_and_deduplicates_recent_servers() {
        let tmp = std::env::temp_dir().join(format!("chat_cfg_test_{}", Uuid::new_v4()));
        let path = tmp.join("client_config.json");

        // Missing file loads clean defaults.
        let mut cfg = ClientConfig::load_from(&path);
        assert_eq!(cfg.server_addr, DEFAULT_SERVER_ADDR);
        assert_eq!(cfg.recent_servers, vec![DEFAULT_SERVER_ADDR]);
        assert!(cfg.auto_login);
        assert!(cfg.load_saved_password(&path).is_none());

        // Recording multiple servers orders MRU first and caps at MAX_RECENT_SERVERS.
        for i in 1..=8 {
            cfg.record_server(&format!("10.0.0.{i}:9000"));
        }
        cfg.record_server("10.0.0.5:9000");
        cfg.save_credentials(&path, "alice", "s3cret-pass-99").unwrap();
        cfg.notifications_enabled = true;
        cfg.notification_sound = false;
        cfg.save_to(&path).unwrap();

        // Plaintext password must NEVER appear in the config JSON on disk.
        let raw_json = std::fs::read_to_string(&path).unwrap();
        assert!(!raw_json.contains("s3cret-pass-99"));

        let mut reloaded = ClientConfig::load_from(&path);
        assert_eq!(reloaded.server_addr, "10.0.0.5:9000");
        assert_eq!(reloaded.last_username.as_deref(), Some("alice"));
        assert!(reloaded.auto_login);
        assert_eq!(
            reloaded.load_saved_password(&path).as_deref(),
            Some("s3cret-pass-99")
        );
        assert!(reloaded.notifications_enabled);
        assert!(!reloaded.notification_sound);
        assert_eq!(reloaded.recent_servers.len(), MAX_RECENT_SERVERS);
        assert_eq!(reloaded.recent_servers[0], "10.0.0.5:9000");
        assert_eq!(reloaded.recent_servers[1], "10.0.0.8:9000");

        // Clearing saved password removes credentials while preserving username.
        reloaded.clear_saved_password();
        reloaded.save_to(&path).unwrap();
        let after_clear = ClientConfig::load_from(&path);
        assert_eq!(after_clear.last_username.as_deref(), Some("alice"));
        assert!(after_clear.load_saved_password(&path).is_none());

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
