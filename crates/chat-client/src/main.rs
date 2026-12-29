#![cfg_attr(all(not(debug_assertions), target_os = "windows"), windows_subsystem = "windows")]

mod app_state;
mod backend;
mod config;
mod notify;
mod theme;
mod views;

use config::ClientConfig;
use gpui_kit::assets::AllAssets;
use gpui_kit::*;
use std::path::PathBuf;
use tracing_subscriber::EnvFilter;
use views::root::{ChatApp, LaunchConfig};

struct Args {
    server: Option<String>,
    downloads: Option<PathBuf>,
    title: String,
    user: Option<String>,
}

fn parse_args() -> Args {
    let mut server = None;
    let mut downloads = None;
    let mut title = "微连 ChatP2P".to_string();
    let mut user = None;

    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--server" => {
                if let Some(v) = it.next() {
                    server = Some(v);
                }
            }
            "--downloads" => {
                if let Some(v) = it.next() {
                    downloads = Some(PathBuf::from(v));
                }
            }
            "--title" => {
                if let Some(v) = it.next() {
                    title = v;
                }
            }
            "--user" => {
                if let Some(v) = it.next() {
                    user = Some(v);
                }
            }
            "-h" | "--help" => {
                println!(
                    "chat-client\n  --server <HOST:PORT> Encrypted TCP server addr (default: 127.0.0.1:9000)\n  --downloads <DIR>    P2P received files directory\n  --title <TITLE>      Window title\n  --user <USERNAME>    Prefill username"
                );
                std::process::exit(0);
            }
            _ => {}
        }
    }

    Args {
        server,
        downloads,
        title,
        user,
    }
}

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let args = parse_args();
    let downloads_dir = args.downloads.unwrap_or_else(|| {
        dirs::download_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("ChatP2P")
    });
    let config_path = ClientConfig::default_path();
    let saved_config = ClientConfig::load_from(&config_path);
    let server_url = args
        .server
        .unwrap_or_else(|| saved_config.server_addr.clone());
    let prefill_username = args
        .user
        .or_else(|| saved_config.last_username.clone());

    let config = LaunchConfig {
        server_url,
        downloads_dir,
        prefill_username,
        window_title: args.title.clone(),
        config_path,
        saved_config,
    };
    let window_title = args.title;

    gpui_kit::application()
        .with_assets(AllAssets)
        .run(move |cx: &mut App| {
            gpui_kit::init(cx);
            cx.set_app_identity("com.chatp2p.desktop", "微连 ChatP2P");
            gpui_kit::component::Theme::set_scrollbar_mode(
                gpui_kit::component::scroll::ScrollbarMode::Hover,
                cx,
            );

            let bounds = Bounds::centered(None, size(px(1060.0), px(720.0)), cx);
            let options = WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                window_min_size: Some(size(px(820.0), px(580.0))),
                titlebar: Some(TitlebarOptions {
                    title: Some(window_title.clone().into()),
                    ..Default::default()
                }),
                ..Default::default()
            };

            let (window_handle, app_entity) = gpui_kit::open_window(options, cx, move |window, cx| {
                cx.new(|cx| ChatApp::new(config.clone(), window, cx))
            })
            .expect("failed to open ChatP2P window");

            // Clicking an OS desktop notification brings the window forward and opens that chat.
            cx.on_system_notification_response(move |response, cx| {
                cx.activate(true);
                let tag = response.tag.clone();
                let app = app_entity.clone();
                let _ = window_handle.update(cx, |_, window, cx| {
                    window.activate_window();
                    app.update(cx, |chat_app, cx| {
                        chat_app.handle_system_notification_click(tag.as_ref(), cx);
                    });
                });
            });

            cx.activate(true);
        });
}
