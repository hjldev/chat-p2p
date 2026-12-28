use anyhow::{Context, Result, anyhow};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tokio::fs::File;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const CHUNK_SIZE: usize = 256 * 1024; // 256 KiB chunks over QUIC stream for high large-file throughput
const MAX_FRAME_LEN: usize = 256 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DirectStreamHeader {
    Probe {
        session_id: String,
    },
    FileOffer {
        session_id: String,
        transfer_id: String,
        from_user_id: String,
        file_name: String,
        file_size: u64,
        /// Optional pre-computed SHA-256 hex digest. When empty, sender streams a
        /// `TransferDigestTrailer` frame immediately after the `file_size` payload bytes.
        file_sha256: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DirectStreamReply {
    ProbeOk,
    Accepted,
    Rejected { reason: String },
}

/// Trailing SHA-256 digest frame sent immediately after exact `file_size` bytes when the sender
/// skips pre-transfer hashing (leaving `DirectStreamHeader::FileOffer::file_sha256` empty).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferDigestTrailer {
    pub file_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferCompleteAck {
    pub verified: bool,
    pub message: String,
}

pub async fn write_json_frame<T: Serialize>(
    send: &mut quinn::SendStream,
    value: &T,
) -> Result<()> {
    let payload = serde_json::to_vec(value)?;
    let len = payload.len() as u32;
    send.write_all(&len.to_be_bytes()).await?;
    send.write_all(&payload).await?;
    Ok(())
}

pub async fn read_json_frame<T: for<'de> Deserialize<'de>>(
    recv: &mut quinn::RecvStream,
) -> Result<T> {
    let mut len_buf = [0u8; 4];
    recv.read_exact(&mut len_buf)
        .await
        .context("read control frame length")?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_FRAME_LEN {
        return Err(anyhow!("control frame exceeds limit: {} bytes", len));
    }
    let mut payload = vec![0u8; len];
    recv.read_exact(&mut payload)
        .await
        .context("read control frame payload")?;
    let val = serde_json::from_slice(&payload).context("decode control frame JSON")?;
    Ok(val)
}

/// Compute SHA-256 hex digest of a local file asynchronously.
pub async fn compute_file_sha256(path: &Path) -> Result<(u64, String)> {
    let mut file = File::open(path)
        .await
        .with_context(|| format!("open file {}", path.display()))?;
    let meta = file.metadata().await?;
    let size = meta.len();

    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; CHUNK_SIZE];
    loop {
        let n = file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok((size, hex::encode(hasher.finalize())))
}

/// Stream exact `file_size` bytes from disk into an accepted QUIC direct stream with live progress
/// callbacks while computing SHA-256 on the fly in a single pass.
///
/// When `send_trailer` is true (sender left `FileOffer::file_sha256` empty so large files appear
/// in the chat timeline immediately), writes a `TransferDigestTrailer` frame immediately after the
/// payload bytes before finishing the stream.
pub async fn stream_file_to_peer<F>(
    send: &mut quinn::SendStream,
    file_path: &Path,
    file_size: u64,
    send_trailer: bool,
    mut on_progress: F,
) -> Result<String>
where
    F: FnMut(u64, f64),
{
    let mut file = match File::open(file_path).await {
        Ok(f) => f,
        Err(e) => {
            let _ = send.reset(1u32.into());
            return Err(e).with_context(|| format!("open file for P2P transfer {}", file_path.display()));
        }
    };
    let current_len = match file.metadata().await {
        Ok(meta) => meta.len(),
        Err(e) => {
            let _ = send.reset(1u32.into());
            return Err(e).with_context(|| format!("stat file for P2P transfer {}", file_path.display()));
        }
    };
    if current_len != file_size {
        let _ = send.reset(1u32.into());
        return Err(anyhow!(
            "本地文件在传输前大小发生变化（原 {} 字节，现 {} 字节），请重新发送",
            file_size,
            current_len
        ));
    }

    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; CHUNK_SIZE];
    let mut sent_bytes: u64 = 0;
    let started = Instant::now();
    let mut last_emit = Instant::now();

    while sent_bytes < file_size {
        let remaining = (file_size - sent_bytes).min(buf.len() as u64) as usize;
        let n = match file.read(&mut buf[..remaining]).await {
            Ok(n) => n,
            Err(e) => {
                let _ = send.reset(1u32.into());
                return Err(e.into());
            }
        };
        if n == 0 {
            let _ = send.reset(1u32.into());
            return Err(anyhow!(
                "本地文件在传输过程中被截断（预期 {} 字节，仅读取 {} 字节）",
                file_size,
                sent_bytes
            ));
        }

        hasher.update(&buf[..n]);
        send.write_all(&buf[..n]).await?;
        sent_bytes += n as u64;

        if last_emit.elapsed() >= Duration::from_millis(80) || sent_bytes >= file_size {
            let secs = started.elapsed().as_secs_f64().max(0.001);
            let speed_bps = sent_bytes as f64 / secs;
            on_progress(sent_bytes, speed_bps);
            last_emit = Instant::now();
        }
    }

    if file_size == 0 {
        on_progress(0, 0.0);
    }

    let actual_sha256 = hex::encode(hasher.finalize());
    if send_trailer {
        write_json_frame(
            send,
            &TransferDigestTrailer {
                file_sha256: actual_sha256.clone(),
            },
        )
        .await
        .context("write streaming SHA-256 digest trailer")?;
    }

    send.finish().context("finish QUIC file send stream")?;
    Ok(actual_sha256)
}

/// Receive exact `expected_size` file bytes directly from a QUIC stream to disk, verifying SHA-256
/// along the way.
///
/// - When `expected_sha256` is non-empty, verifies against that pre-computed digest and ensures no
///   unexpected trailing bytes exist on the stream.
/// - When `expected_sha256` is empty (zero-delay streaming mode), reads `TransferDigestTrailer`
///   immediately following the exact `expected_size` bytes and verifies against its SHA-256.
pub async fn receive_file_from_peer<F>(
    recv: &mut quinn::RecvStream,
    downloads_dir: &Path,
    file_name: &str,
    expected_size: u64,
    expected_sha256: &str,
    mut on_progress: F,
) -> Result<PathBuf>
where
    F: FnMut(u64, f64),
{
    tokio::fs::create_dir_all(downloads_dir)
        .await
        .with_context(|| format!("create downloads dir {}", downloads_dir.display()))?;

    let safe_name = sanitize_file_name(file_name);
    let save_path = unique_dest_path(downloads_dir, &safe_name);
    let mut file = File::create(&save_path)
        .await
        .with_context(|| format!("create destination file {}", save_path.display()))?;

    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; CHUNK_SIZE];
    let mut received_bytes: u64 = 0;
    let started = Instant::now();
    let mut last_emit = Instant::now();

    while received_bytes < expected_size {
        let remaining = (expected_size - received_bytes).min(buf.len() as u64) as usize;
        let chunk = match recv.read(&mut buf[..remaining]).await {
            Ok(c) => c,
            Err(e) => {
                drop(file);
                let _ = tokio::fs::remove_file(&save_path).await;
                return Err(e.into());
            }
        };
        match chunk {
            Some(0) => continue,
            Some(n) => {
                if let Err(e) = file.write_all(&buf[..n]).await {
                    drop(file);
                    let _ = tokio::fs::remove_file(&save_path).await;
                    return Err(e.into());
                }
                hasher.update(&buf[..n]);
                received_bytes += n as u64;

                if last_emit.elapsed() >= Duration::from_millis(80)
                    || received_bytes >= expected_size
                {
                    let secs = started.elapsed().as_secs_f64().max(0.001);
                    let speed_bps = received_bytes as f64 / secs;
                    on_progress(received_bytes, speed_bps);
                    last_emit = Instant::now();
                }
            }
            None => break,
        }
    }

    if let Err(e) = file.flush().await {
        drop(file);
        let _ = tokio::fs::remove_file(&save_path).await;
        return Err(e.into());
    }
    drop(file);

    if received_bytes != expected_size {
        let _ = tokio::fs::remove_file(&save_path).await;
        return Err(anyhow!(
            "文件大小不匹配: 预期 {} 字节，实际接收 {} 字节",
            expected_size,
            received_bytes
        ));
    }

    if expected_size == 0 {
        on_progress(0, 0.0);
    }

    let expected_digest = if expected_sha256.is_empty() {
        let trailer: TransferDigestTrailer = match read_json_frame(recv).await {
            Ok(t) => t,
            Err(e) => {
                let _ = tokio::fs::remove_file(&save_path).await;
                return Err(e.context("读取文件尾部 SHA-256 校验帧失败"));
            }
        };
        if trailer.file_sha256.is_empty() {
            let _ = tokio::fs::remove_file(&save_path).await;
            return Err(anyhow!("发送方未提供有效的文件 SHA-256 校验值"));
        }
        trailer.file_sha256
    } else {
        let mut extra = [0u8; 1];
        match recv.read(&mut extra).await {
            Ok(Some(n)) if n > 0 => {
                let _ = tokio::fs::remove_file(&save_path).await;
                return Err(anyhow!("文件流包含多余数据，超出预期 {} 字节", expected_size));
            }
            Ok(_) => {}
            Err(e) => {
                let _ = tokio::fs::remove_file(&save_path).await;
                return Err(e.into());
            }
        }
        expected_sha256.to_string()
    };

    let actual_sha256 = hex::encode(hasher.finalize());
    if actual_sha256 != expected_digest {
        let _ = tokio::fs::remove_file(&save_path).await;
        return Err(anyhow!("文件 SHA-256 校验失败，已清理损坏文件"));
    }

    Ok(save_path)
}

fn sanitize_file_name(raw: &str) -> String {
    let base = Path::new(raw)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("received_file");
    let cleaned: String = base
        .chars()
        .map(|c| match c {
            '/' | '\\' | '\0' | ':' => '_',
            _ => c,
        })
        .collect();
    if cleaned.is_empty() {
        "received_file".to_string()
    } else {
        cleaned
    }
}

fn unique_dest_path(dir: &Path, file_name: &str) -> PathBuf {
    let candidate = dir.join(file_name);
    if !candidate.exists() {
        return candidate;
    }
    let path = Path::new(file_name);
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(file_name);
    let ext = path.extension().and_then(|s| s.to_str());

    for i in 1..10_000 {
        let next = match ext {
            Some(e) => dir.join(format!("{stem} ({i}).{e}")),
            None => dir.join(format!("{stem} ({i})")),
        };
        if !next.exists() {
            return next;
        }
    }
    dir.join(format!("{}_{}", uuid::Uuid::new_v4(), file_name))
}
