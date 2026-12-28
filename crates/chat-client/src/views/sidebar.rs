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
                            let info = match (this.state.reflexive_addr, this.state.local_udp_addr) {
                                (Some(r), Some(l)) => format!(
                                    "当前账号：{} (@{}) | {} | STUN 外网 {} | 本地 UDP :{}",
                                    me.nickname, me.username, nat_label, r, l.port()
                                ),
                                (None, Some(l)) => format!(
                                    "当前账号：{} (@{}) | {} | 本地 P2P UDP :{}",
                                    me.nickname, me.username, nat_label, l.port()
                                ),
                                _ => format!(
                                    "当前账号：{} (@{}) | {}",
                                    me.nickname, me.username, nat_label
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
