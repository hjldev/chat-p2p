use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};
use std::io;
use std::path::Path;

const VAULT_AAD: &[u8] = b"chatp2p-local-cred-v1";
const TOKEN_PREFIX: &str = "v1:";

/// Restrict file permissions to owner read/write only (`0600`) on Unix systems.
pub fn restrict_owner_only(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

/// Load a persistent 32-byte symmetric vault key from `key_path`, or generate and save a fresh
/// cryptographically random key (owner-only `0600` on Unix) if absent or invalid.
pub fn load_or_create_vault_key(key_path: &Path) -> io::Result<[u8; 32]> {
    if let Ok(raw) = std::fs::read_to_string(key_path) {
        if let Ok(bytes) = hex::decode(raw.trim()) {
            if bytes.len() == 32 {
                let mut key = [0u8; 32];
                key.copy_from_slice(&bytes);
                restrict_owner_only(key_path);
                return Ok(key);
            }
        }
    }

    if let Some(parent) = key_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }

    let rng = SystemRandom::new();
    let mut key = [0u8; 32];
    rng.fill(&mut key)
        .map_err(|_| io::Error::other("system CSPRNG failed to generate vault key"))?;

    let tmp_name = format!(
        "{}.{}.tmp",
        key_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(".vault.key"),
        std::process::id()
    );
    let tmp_path = key_path.with_file_name(tmp_name);
    let encoded = hex::encode(key);
    std::fs::write(&tmp_path, &encoded)?;
    restrict_owner_only(&tmp_path);
    if std::fs::rename(&tmp_path, key_path).is_err() {
        let _ = std::fs::remove_file(&tmp_path);
        std::fs::write(key_path, &encoded)?;
    }
    restrict_owner_only(key_path);
    Ok(key)
}

/// Encrypt a local secret string using ChaCha20-Poly1305 with a fresh random 96-bit nonce.
pub fn seal_local_secret(key_bytes: &[u8; 32], plaintext: &str) -> io::Result<String> {
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, key_bytes)
        .map_err(|_| io::Error::other("invalid vault key"))?;
    let key = LessSafeKey::new(unbound);

    let rng = SystemRandom::new();
    let mut nonce_bytes = [0u8; 12];
    rng.fill(&mut nonce_bytes)
        .map_err(|_| io::Error::other("system CSPRNG failed to generate nonce"))?;
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);

    let mut in_out = plaintext.as_bytes().to_vec();
    key.seal_in_place_append_tag(nonce, Aad::from(VAULT_AAD), &mut in_out)
        .map_err(|_| io::Error::other("AEAD encryption failed"))?;

    Ok(format!(
        "{}{}:{}",
        TOKEN_PREFIX,
        hex::encode(nonce_bytes),
        hex::encode(in_out)
    ))
}

/// Decrypt an AEAD-protected local secret previously produced by `seal_local_secret`.
pub fn open_local_secret(key_bytes: &[u8; 32], token: &str) -> Option<String> {
    let rest = token.strip_prefix(TOKEN_PREFIX)?;
    let (nonce_hex, ct_hex) = rest.split_once(':')?;
    let nonce_vec = hex::decode(nonce_hex).ok()?;
    if nonce_vec.len() != 12 {
        return None;
    }
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes.copy_from_slice(&nonce_vec);

    let mut in_out = hex::decode(ct_hex).ok()?;
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, key_bytes).ok()?;
    let key = LessSafeKey::new(unbound);
    let pt = key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(VAULT_AAD),
            &mut in_out,
        )
        .ok()?;
    String::from_utf8(pt.to_vec()).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn seal_open_roundtrip_and_tamper_rejection() {
        let tmp = std::env::temp_dir().join(format!("chat_vault_test_{}", Uuid::new_v4()));
        let key_path = tmp.join(".vault.key");

        let key1 = load_or_create_vault_key(&key_path).unwrap();
        let key2 = load_or_create_vault_key(&key_path).unwrap();
        assert_eq!(key1, key2, "vault key must persist across loads");

        let secret = "MyS3cretP@ssw0rd!中文";
        let token1 = seal_local_secret(&key1, secret).unwrap();
        let token2 = seal_local_secret(&key1, secret).unwrap();
        assert_ne!(token1, token2, "fresh random nonce must produce distinct ciphertexts");
        assert!(!token1.contains(secret));
        assert_eq!(open_local_secret(&key2, &token1).as_deref(), Some(secret));

        // Wrong key must fail authentication.
        let mut wrong_key = key1;
        wrong_key[0] ^= 0xFF;
        assert_eq!(open_local_secret(&wrong_key, &token1), None);

        // Tampered ciphertext must fail Poly1305 verification.
        let mut tampered = token1.clone();
        let last = tampered.pop().unwrap();
        tampered.push(if last == 'a' { 'b' } else { 'a' });
        assert_eq!(open_local_secret(&key1, &tampered), None);

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
