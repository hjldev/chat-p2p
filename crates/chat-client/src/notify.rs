use std::sync::atomic::{AtomicI64, Ordering};

const MIN_SOUND_INTERVAL_MS: i64 = 800;
static LAST_SOUND_AT_MS: AtomicI64 = AtomicI64::new(0);

/// Play a brief, non-blocking native notification chime on macOS / Windows / Linux.
/// Rate-limited to at most once every 800ms so rapid message bursts never spam audio.
pub fn play_notification_sound() {
    let now = chrono::Utc::now().timestamp_millis();
    let prev = LAST_SOUND_AT_MS.load(Ordering::Relaxed);
    if now.saturating_sub(prev) < MIN_SOUND_INTERVAL_MS {
        return;
    }
    if LAST_SOUND_AT_MS
        .compare_exchange(prev, now, Ordering::SeqCst, Ordering::Relaxed)
        .is_err()
    {
        return;
    }

    std::thread::spawn(play_sound_blocking);
}

#[cfg(target_os = "macos")]
fn play_sound_blocking() {
    let sounds = [
        "/System/Library/Sounds/Glass.aiff",
        "/System/Library/Sounds/Pop.aiff",
    ];
    for path in sounds {
        if std::path::Path::new(path).exists() {
            if let Ok(mut child) = std::process::Command::new("/usr/bin/afplay")
                .arg(path)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
            {
                let _ = child.wait();
                return;
            }
        }
    }
}

#[cfg(target_os = "windows")]
fn play_sound_blocking() {
    #[link(name = "user32")]
    unsafe extern "system" {
        fn MessageBeep(utype: u32) -> i32;
    }
    const MB_ICONASTERISK: u32 = 0x0000_0040;
    unsafe {
        let _ = MessageBeep(MB_ICONASTERISK);
    }
}

#[cfg(target_os = "linux")]
fn play_sound_blocking() {
    let candidates: &[(&str, &[&str])] = &[
        (
            "paplay",
            &["/usr/share/sounds/freedesktop/stereo/message-new-instant.oga"],
        ),
        (
            "pw-play",
            &["/usr/share/sounds/freedesktop/stereo/message-new-instant.oga"],
        ),
        ("canberra-gtk-play", &["-i", "message-new-instant"]),
    ];
    for (bin, args) in candidates {
        if let Ok(mut child) = std::process::Command::new(bin)
            .args(*args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
        {
            let _ = child.wait();
            return;
        }
    }
}

#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
fn play_sound_blocking() {}

/// Truncate long notification previews cleanly on UTF-8 character boundaries.
pub fn truncate_preview(raw: &str, max_chars: usize) -> String {
    let single_line = raw.replace(['\r', '\n'], " ");
    let trimmed = single_line.trim();
    let count = trimmed.chars().count();
    if count <= max_chars {
        trimmed.to_string()
    } else {
        let mut out: String = trimmed.chars().take(max_chars.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

/// Format dynamic window title with unread indicator (e.g. `微连 ChatP2P (3)`).
pub fn format_window_title(base_title: &str, unread_total: usize) -> String {
    if unread_total == 0 {
        base_title.to_string()
    } else if unread_total > 99 {
        format!("{base_title} (99+)")
    } else {
        format!("{base_title} ({unread_total})")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preview_truncation_and_window_title_formatting() {
        assert_eq!(truncate_preview("你好\n世界", 20), "你好 世界");
        assert_eq!(truncate_preview("一二三四五六七八九十", 6), "一二三四五…");
        assert_eq!(format_window_title("微连 ChatP2P", 0), "微连 ChatP2P");
        assert_eq!(format_window_title("微连 ChatP2P", 5), "微连 ChatP2P (5)");
        assert_eq!(format_window_title("微连 ChatP2P", 120), "微连 ChatP2P (99+)");
    }
}
