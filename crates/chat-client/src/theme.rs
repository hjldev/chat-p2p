use chrono::{Local, TimeZone};
use gpui_kit::*;

/// Classic WeChat Desktop macOS color tokens.
pub mod colors {
    use gpui_kit::{Rgba, rgb};

    pub const SIDEBAR_BG: u32 = 0x2E2E2E;
    pub const SIDEBAR_HOVER: u32 = 0x3A3A3A;
    pub const SIDEBAR_ICON: u32 = 0x979797;
    pub const WECHAT_GREEN: u32 = 0x07C160;
    pub const WECHAT_GREEN_HOVER: u32 = 0x06AD56;
    pub const WECHAT_GREEN_SOFT: u32 = 0xE7F8EE;

    pub const LIST_BG: u32 = 0xF7F7F7;
    pub const LIST_HOVER: u32 = 0xEAEAEA;
    pub const LIST_SELECTED: u32 = 0xDEDEDE;
    pub const SEARCH_BG: u32 = 0xE2E2E2;

    pub const CHAT_BG: u32 = 0xF5F5F5;
    pub const HEADER_BG: u32 = 0xF5F5F5;
    pub const COMPOSER_BG: u32 = 0xF5F5F5;
    pub const BORDER: u32 = 0xE5E5E5;

    pub const BUBBLE_SELF: u32 = 0x95EC69;
    pub const BUBBLE_PEER: u32 = 0xFFFFFF;

    pub const TEXT_PRIMARY: u32 = 0x181818;
    pub const TEXT_SECONDARY: u32 = 0x7F7F7F;
    pub const TEXT_MUTED: u32 = 0x9E9E9E;

    pub const BADGE_RED: u32 = 0xFA5151;
    pub const WARN_AMBER: u32 = 0xFA9D3B;
    pub const WARN_BG: u32 = 0xFFF7E6;
    pub const ERR_RED: u32 = 0xE5484D;
    pub const ERR_BG: u32 = 0xFFF1F0;
    pub const INFO_BLUE: u32 = 0x2782D7;

    pub fn c(hex: u32) -> Rgba {
        rgb(hex)
    }
}

/// Render a WeChat-style rounded-square avatar tile using the first character of the nickname.
pub fn render_avatar(nickname: &str, color_hex: u32, size_px: f32, online: Option<bool>) -> Div {
    let initial: String = nickname
        .chars()
        .next()
        .map(|ch| ch.to_uppercase().to_string())
        .unwrap_or_else(|| "?".to_string());

    let font_size = (size_px * 0.44).max(12.0);

    let mut tile = div()
        .relative()
        .flex()
        .items_center()
        .justify_center()
        .flex_shrink_0()
        .w(px(size_px))
        .h(px(size_px))
        .rounded(px(6.0))
        .bg(colors::c(color_hex))
        .text_color(rgb(0xFFFFFF))
        .text_size(px(font_size))
        .font_weight(FontWeight::SEMIBOLD)
        .child(initial);

    if let Some(is_online) = online {
        let dot_color = if is_online {
            colors::WECHAT_GREEN
        } else {
            0xB2B2B2
        };
        tile = tile.child(
            div()
                .absolute()
                .bottom(px(-2.0))
                .right(px(-2.0))
                .w(px(10.0))
                .h(px(10.0))
                .rounded_full()
                .bg(colors::c(dot_color))
                .border_2()
                .border_color(rgb(0xFFFFFF)),
        );
    }

    tile
}

pub fn format_timestamp_short(ts_ms: i64) -> String {
    let Some(dt) = Local.timestamp_millis_opt(ts_ms).single() else {
        return String::new();
    };
    let now = Local::now();
    if dt.date_naive() == now.date_naive() {
        dt.format("%H:%M").to_string()
    } else {
        dt.format("%m/%d %H:%M").to_string()
    }
}

pub fn format_speed(bps: f64) -> String {
    if bps <= 0.0 {
        return "0 KB/s".to_string();
    }
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    if bps >= MB {
        format!("{:.1} MB/s", bps / MB)
    } else {
        format!("{:.0} KB/s", bps / KB)
    }
}

/// Pick an accent color for a file extension badge (WeChat-like visual cue).
pub fn file_badge_meta(file_name: &str) -> (&'static str, u32) {
    let ext = file_name
        .rsplit('.')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "pdf" => ("PDF", 0xE5484D),
        "zip" | "tar" | "gz" | "7z" | "rar" => ("ZIP", 0xFA9D3B),
        "png" | "jpg" | "jpeg" | "gif" | "webp" | "svg" => ("IMG", 0x07C160),
        "mp4" | "mov" | "mkv" | "avi" => ("VID", 0x7B61FF),
        "mp3" | "wav" | "flac" => ("AUD", 0xE67E22),
        "doc" | "docx" | "md" | "txt" => ("DOC", 0x2782D7),
        "xls" | "xlsx" | "csv" => ("XLS", 0x16A085),
        "rs" | "toml" | "json" | "py" | "ts" | "js" => ("CODE", 0x3B82F6),
        _ => ("FILE", 0x6B7280),
    }
}
