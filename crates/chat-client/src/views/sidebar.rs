use crate::app_state::ActiveTab;
use crate::theme::{colors, render_avatar};
use crate::views::root::ChatApp;
use gpui_kit::assets::IconName;
use gpui_kit::component::Icon;
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

/// Classic WeChat Desktop dark left navigation rail (#2E2E2E).
pub fn render_sidebar(app: &mut ChatApp, cx: &mut Context<ChatApp>) -> impl IntoElement {
    let me = app.state.me.clone().unwrap();
    let total_unread = app.state.total_unread();
    let pending_reqs = app.state.pending_incoming_requests();
    let active_tab = app.state.active_tab;
    let nat_blocked = app.state.simulate_nat_block;
    let settings_open = app.state.settings_open;
    let notifications_enabled = app.state.notifications_enabled;

    div()
        .flex()
        .flex_col()
        .items_center()
        .justify_between()
        .flex_shrink_0()
        .w(px(62.0))
        .h_full()
        .py_5()
        .bg(colors::c(colors::SIDEBAR_BG))
        // Top section: User avatar + Main nav icons
        .child(
            div()
                .flex()
                .flex_col()
                .items_center()
                .gap_5()
                // Own avatar
                .child(
                    div()
                        .id("me-avatar")
                        .cursor_pointer()
                        .child(render_avatar(&me.nickname, me.avatar_color, 38.0, Some(app.state.connected)))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            let nat_label = this.state.local_nat_type.label_zh();
                            let srv = this.state.current_server_addr.as_str();
                            let info = match (this.state.reflexive_addr, this.state.local_udp_addr) {
                                (Some(r), Some(l)) => format!(
                                    "当前账号：{} (@{}) | 服务器 {} | {} | STUN 外网 {} | 本地 UDP :{}",
                                    me.nickname, me.username, srv, nat_label, r, l.port()
                                ),
                                (None, Some(l)) => format!(
                                    "当前账号：{} (@{}) | 服务器 {} | {} | 本地 P2P UDP :{}",
                                    me.nickname, me.username, srv, nat_label, l.port()
                                ),
                                _ => format!(
                                    "当前账号：{} (@{}) | 服务器 {} | {}",
                                    me.nickname, me.username, srv, nat_label
                                ),
                            };
                            this.state.toast = Some((info, false));
                            cx.notify();
                        })),
                )
                // Chats tab
                .child(nav_item(
                    "nav-chats",
                    IconName::MessageCircle,
                    active_tab == ActiveTab::Chats,
                    total_unread as usize,
                    cx.listener(|this, _, _, cx| {
                        this.state.active_tab = ActiveTab::Chats;
                        cx.notify();
                    }),
                ))
                // Contacts tab
                .child(nav_item(
                    "nav-contacts",
                    IconName::Users,
                    active_tab == ActiveTab::Contacts,
                    pending_reqs,
                    cx.listener(|this, _, _, cx| {
                        this.state.active_tab = ActiveTab::Contacts;
                        cx.notify();
                    }),
                )),
        )
        // Bottom utilities: NAT Block Test Toggle + Logout
        .child(
            div()
                .flex()
                .flex_col()
                .items_center()
                .gap_4()
                // Toggle simulated symmetric NAT block (makes testing direct vs server-only effortless!)
                .child(
                    div()
                        .id("toggle-nat-block")
                        .flex()
                        .flex_col()
                        .items_center()
                        .justify_center()
                        .w(px(42.0))
                        .h(px(42.0))
                        .rounded(px(8.0))
                        .cursor_pointer()
                        .bg(if nat_blocked {
                            colors::c(0x4D2C14)
                        } else {
                            colors::c(colors::SIDEBAR_BG)
                        })
                        .hover(|s| s.bg(colors::c(colors::SIDEBAR_HOVER)))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.toggle_simulate_nat_block(cx);
                        }))
                        .child(
                            Icon::new(if nat_blocked {
                                IconName::WifiOff
                            } else {
                                IconName::Wifi
                            })
                            .size(px(20.0))
                            .text_color(if nat_blocked {
                                colors::c(colors::WARN_AMBER)
                            } else {
                                colors::c(colors::WECHAT_GREEN)
                            }),
                        )
                        .child(
                            div()
                                .text_size(px(9.0))
                                .text_color(if nat_blocked {
                                    colors::c(colors::WARN_AMBER)
                                } else {
                                    colors::c(colors::SIDEBAR_ICON)
                                })
                                .child(if nat_blocked { "禁直连" } else { "P2P" }),
                        ),
                )
                // Quick notification mute / unmute toggle
                .child(
                    div()
                        .id("nav-notify-toggle")
                        .flex()
                        .flex_col()
                        .items_center()
                        .justify_center()
                        .w(px(42.0))
                        .h(px(42.0))
                        .rounded(px(8.0))
                        .cursor_pointer()
                        .bg(colors::c(colors::SIDEBAR_BG))
                        .hover(|s| s.bg(colors::c(colors::SIDEBAR_HOVER)))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.toggle_notifications_enabled(cx);
                        }))
                        .child(
                            Icon::new(if notifications_enabled {
                                IconName::Bell
                            } else {
                                IconName::BellOff
                            })
                            .size(px(19.0))
                            .text_color(if notifications_enabled {
                                colors::c(colors::WECHAT_GREEN)
                            } else {
                                colors::c(colors::SIDEBAR_ICON)
                            }),
                        )
                        .child(
                            div()
                                .text_size(px(9.0))
                                .text_color(colors::c(colors::SIDEBAR_ICON))
                                .child(if notifications_enabled { "提醒" } else { "免打扰" }),
                        ),
                )
                // Dynamic server & network settings button
                .child(
                    div()
                        .id("nav-settings")
                        .flex()
                        .flex_col()
                        .items_center()
                        .justify_center()
                        .w(px(42.0))
                        .h(px(42.0))
                        .rounded(px(8.0))
                        .cursor_pointer()
                        .bg(if settings_open {
                            colors::c(colors::SIDEBAR_HOVER)
                        } else {
                            colors::c(colors::SIDEBAR_BG)
                        })
                        .hover(|s| s.bg(colors::c(colors::SIDEBAR_HOVER)))
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.open_settings_modal(window, cx);
                        }))
                        .child(
                            Icon::new(IconName::Settings)
                                .size(px(19.0))
                                .text_color(if settings_open {
                                    colors::c(colors::WECHAT_GREEN)
                                } else {
                                    colors::c(colors::SIDEBAR_ICON)
                                }),
                        )
                        .child(
                            div()
                                .text_size(px(9.0))
                                .text_color(if settings_open {
                                    colors::c(colors::WECHAT_GREEN)
                                } else {
                                    colors::c(colors::SIDEBAR_ICON)
                                })
                                .child("设置"),
                        ),
                )
                // Logout button
                .child(
                    div()
                        .id("nav-logout")
                        .flex()
                        .items_center()
                        .justify_center()
                        .w(px(38.0))
                        .h(px(38.0))
                        .rounded(px(8.0))
                        .cursor_pointer()
                        .hover(|s| s.bg(colors::c(colors::SIDEBAR_HOVER)))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.logout(cx);
                        }))
                        .child(
                            Icon::new(IconName::LogOut)
                                .size(px(19.0))
                                .text_color(colors::c(colors::SIDEBAR_ICON)),
                        ),
                ),
        )
}

fn nav_item(
    id: &'static str,
    icon: IconName,
    active: bool,
    badge_count: usize,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    div()
        .id(id)
        .relative()
        .flex()
        .items_center()
        .justify_center()
        .w(px(40.0))
        .h(px(40.0))
        .rounded(px(8.0))
        .cursor_pointer()
        .hover(|s| s.bg(colors::c(colors::SIDEBAR_HOVER)))
        .on_click(on_click)
        .child(
            Icon::new(icon)
                .size(px(22.0))
                .text_color(if active {
                    colors::c(colors::WECHAT_GREEN)
                } else {
                    colors::c(colors::SIDEBAR_ICON)
                }),
        )
        .when(badge_count > 0, |el| {
            let label = if badge_count > 99 {
                "99+".to_string()
            } else {
                badge_count.to_string()
            };
            el.child(
                div()
                    .absolute()
                    .top(px(2.0))
                    .right(px(2.0))
                    .min_w(px(16.0))
                    .h(px(16.0))
                    .px_1()
                    .rounded_full()
                    .bg(colors::c(colors::BADGE_RED))
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_size(px(10.0))
                    .font_weight(FontWeight::BOLD)
                    .text_color(rgb(0xFFFFFF))
                    .child(label),
            )
        })
}
