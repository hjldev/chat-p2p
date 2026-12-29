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

gpui_kit::actions!(chat_p2p, [Quit]);
#[cfg(target_os = "macos")]
gpui_kit::actions!(chat_p2p, [HideWindow]);

fn open_main_window(config: LaunchConfig, window_title: String, cx: &mut App) {
    let bounds = Bounds::centered(None, size(px(1060.0), px(720.0)), cx);
    let options = WindowOptions {
        window_bounds: Some(WindowBounds::Windowed(bounds)),
        window_min_size: Some(size(px(820.0), px(580.0))),
        titlebar: Some(TitlebarOptions {
            title: Some(window_title.into()),
            ..Default::default()
        }),
        ..Default::default()
    };

    let (window_handle, app_entity) = gpui_kit::open_window(options, cx, move |window, cx| {
        // On macOS, clicking the top-left red close button hides the app to background
        // (matching WeChat Desktop) so the TLS chat connection, P2P engine, and desktop
        // notifications stay alive, and clicking the Dock icon immediately restores the window.
        #[cfg(target_os = "macos")]
        window.on_window_should_close(cx, |_window, cx| {
            cx.hide();
            false
        });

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
}

struct Args {
    server: Option<String>,
    downloads: Option<PathBuf>,
    title: String,
    user: Option<String>,
    no_auto_login: bool,
}

fn parse_args() -> Args {
    let mut server = None;
    let mut downloads = None;
    let mut title = "微连 ChatP2P".to_string();
    let mut user = None;
    let mut no_auto_login = false;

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
            "--no-auto-login" => {
                no_auto_login = true;
            }
            "-h" | "--help" => {
                println!(
                    "chat-client\n  --server <HOST:PORT> Encrypted TCP server addr (default: 127.0.0.1:9000)\n  --downloads <DIR>    P2P received files directory\n  --title <TITLE>      Window title\n  --user <USERNAME>    Prefill username\n  --no-auto-login      Disable automatic login for this launch"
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
        no_auto_login,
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
    let user_overridden = args
        .user
        .as_deref()
        .is_some_and(|u| saved_config.last_username.as_deref() != Some(u));
    let allow_auto_login = !args.no_auto_login && !user_overridden;
    let server_url = args
        .server
        .clone()
        .unwrap_or_else(|| saved_config.server_addr.clone());
    let prefill_username = args
        .user
        .clone()
        .or_else(|| saved_config.last_username.clone());

    let config = LaunchConfig {
        server_url,
        downloads_dir: downloads_dir.clone(),
        prefill_username,
        window_title: args.title.clone(),
        config_path: config_path.clone(),
        saved_config,
        allow_auto_login,
    };
    let window_title = args.title;

    let reopen_server_arg = args.server;
    let reopen_user_arg = args.user;
    let reopen_no_auto_login = args.no_auto_login;
    let title_for_reopen = window_title.clone();

    let app = gpui_kit::application().with_assets(AllAssets);
    app.on_reopen(move |cx| {
        if let Some(window) = cx.windows().into_iter().next() {
            cx.activate(true);
            let _ = window.update(cx, |_, window, _| {
                window.activate_window();
            });
        } else {
            let fresh_saved = ClientConfig::load_from(&config_path);
            let user_ovr = reopen_user_arg
                .as_deref()
                .is_some_and(|u| fresh_saved.last_username.as_deref() != Some(u));
            let fresh_cfg = LaunchConfig {
                server_url: reopen_server_arg
                    .clone()
                    .unwrap_or_else(|| fresh_saved.server_addr.clone()),
                downloads_dir: downloads_dir.clone(),
                prefill_username: reopen_user_arg
                    .clone()
                    .or_else(|| fresh_saved.last_username.clone()),
                window_title: title_for_reopen.clone(),
                config_path: config_path.clone(),
                saved_config: fresh_saved,
                allow_auto_login: !reopen_no_auto_login && !user_ovr,
            };
            open_main_window(fresh_cfg, title_for_reopen.clone(), cx);
            cx.activate(true);
        }
    });

    app.run(move |cx: &mut App| {
        gpui_kit::init(cx);
        cx.set_app_identity("com.chatp2p.desktop", "微连 ChatP2P");
        gpui_kit::component::Theme::set_scrollbar_mode(
            gpui_kit::component::scroll::ScrollbarMode::Hover,
            cx,
        );

        cx.on_action(|_: &Quit, cx| cx.quit());
        #[cfg(target_os = "macos")]
        {
            cx.on_action(|_: &HideWindow, cx| cx.hide());
            cx.bind_keys([
                KeyBinding::new("cmd-q", Quit, None),
                KeyBinding::new("cmd-w", HideWindow, None),
            ]);
            cx.set_menus(vec![Menu::new("微连 ChatP2P").items(vec![
                MenuItem::action("隐藏窗口", HideWindow),
                MenuItem::separator(),
                MenuItem::action("退出微连 ChatP2P", Quit),
            ])]);
        }
        #[cfg(not(target_os = "macos"))]
        {
            cx.on_window_closed(|cx, _| {
                if cx.windows().is_empty() {
                    cx.quit();
                }
            })
            .detach();
        }

        open_main_window(config.clone(), window_title.clone(), cx);
        cx.activate(true);
    });
}
