use crate::app_state::{ActiveTab, ContactsSubView, PeerP2pStatus};
use crate::theme::{colors, format_timestamp_short, render_avatar};
use crate::views::root::ChatApp;
use gpui_kit::assets::IconName;
use gpui_kit::component::input::Input;
use gpui_kit::component::scroll::ScrollableElement;
use gpui_kit::component::{Icon, Sizable as _};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

/// WeChat middle column: search bar + '+' add friend button + Conversations or Contacts list.
pub fn render_list_panel(app: &mut ChatApp, cx: &mut Context<ChatApp>) -> impl IntoElement {
    let filter_text = app.filter_input.read(cx).value().trim().to_lowercase();
    let active_tab = app.state.active_tab;
    let is_reconnecting = app.state.reconnecting || !app.state.connected;
    let reconnect_attempt = app.state.reconnect_attempt;
    let reconnect_delay = app.state.reconnect_delay_secs;

    div()
        .flex()
        .flex_col()
        .flex_shrink_0()
        .w(px(264.0))
        .h_full()
        .bg(colors::c(colors::LIST_BG))
        .border_r_1()
        .border_color(colors::c(colors::BORDER))
        // Top search bar + quick '+' Add Friend button
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap_2()
                .px_3()
                .h(px(56.0))
                .border_b_1()
                .border_color(colors::c(colors::BORDER))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .child(Input::new(&app.filter_input).small().cleanable(true)),
                )
                .child(
                    div()
                        .id("quick-add-friend")
                        .flex()
                        .items_center()
                        .justify_center()
                        .flex_shrink_0()
                        .w(px(30.0))
                        .h(px(30.0))
                        .rounded(px(6.0))
                        .bg(colors::c(colors::SEARCH_BG))
                        .hover(|s| s.bg(colors::c(0xD5D5D5)))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.state.active_tab = ActiveTab::Contacts;
                            this.state.contacts_subview = ContactsSubView::AddFriend;
                            this.trigger_user_search(cx);
                            cx.notify();
                        }))
                        .child(
                            Icon::new(IconName::Plus)
                                .size(px(16.0))
                                .text_color(colors::c(0x555555)),
                        ),
                ),
        )
        // WeChat-style connection lost / auto-reconnecting banner
        .when(is_reconnecting, |el| {
            let label = if reconnect_attempt > 0 {
                format!(
                    "连接断开，{}s 后第 {} 次重连...",
                    reconnect_delay, reconnect_attempt
                )
            } else {
                "与服务器连接断开，正在重连...".to_string()
            };
            el.child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .px_3()
                    .py(px(7.0))
                    .bg(colors::c(colors::WARN_BG))
                    .border_b_1()
                    .border_color(colors::c(0xFFE58F))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_size(px(11.0))
                            .text_color(colors::c(0xA85B00))
                            .truncate()
                            .child(label),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .flex_shrink_0()
                            .child(
                                div()
                                    .id("btn-change-server")
                                    .cursor_pointer()
                                    .text_size(px(11.0))
                                    .text_color(colors::c(0xA85B00))
                                    .hover(|s| s.text_color(colors::c(colors::TEXT_PRIMARY)))
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.open_settings_modal(window, cx);
                                    }))
                                    .child("改地址"),
                            )
                            .child(
                                div()
                                    .id("btn-reconnect-now")
                                    .cursor_pointer()
                                    .text_size(px(11.0))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(colors::c(colors::INFO_BLUE))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.reconnect_now(cx);
                                    }))
                                    .child("立即重连"),
                            ),
                    ),
            )
        })
        // Scrollable list content (keep scrollbar overlay on outer stationary `.relative()` wrapper)
        .child(
            div()
                .relative()
                .flex()
                .flex_col()
                .flex_1()
                .min_h_0()
                .min_w_0()
                .overflow_hidden()
                .child(
                    div()
                        .id("middle-list-scroll")
                        .flex_1()
                        .min_h_0()
                        .w_full()
                        .flex()
                        .flex_col()
                        .overflow_y_scroll()
                        .restrict_scroll_to_axis()
                        .track_scroll(&app.list_scroll)
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .flex_none()
                                .w_full()
                                .child(match active_tab {
                                    ActiveTab::Chats => {
                                        render_conversations_list(app, &filter_text, cx)
                                            .into_any_element()
                                    }
                                    ActiveTab::Contacts => {
                                        render_contacts_list(app, &filter_text, cx)
                                            .into_any_element()
                                    }
                                }),
                        ),
                )
                .vertical_scrollbar(&app.list_scroll),
        )
}

fn render_conversations_list(
    app: &mut ChatApp,
    filter: &str,
    cx: &mut Context<ChatApp>,
) -> impl IntoElement {
    let selected_id = app.state.selected_chat_peer_id.clone();
    let items: Vec<_> = app
        .state
        .conversations
        .iter()
        .filter(|c| {
            filter.is_empty()
                || c.peer.nickname.to_lowercase().contains(filter)
                || c.peer.username.to_lowercase().contains(filter)
        })
        .cloned()
        .collect();

    if items.is_empty() {
        return div()
            .flex()
            .flex_col()
            .items_center()
            .justify_center()
            .py_12()
            .px_4()
            .gap_2()
            .child(
                div()
                    .text_sm()
                    .text_color(colors::c(colors::TEXT_SECONDARY))
                    .child("暂无会话"),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(colors::c(colors::TEXT_MUTED))
                    .child("点击右上角 + 添加好友开始聊天"),
            )
            .into_any_element();
    }

    div()
        .flex()
        .flex_col()
        .children(items.into_iter().map(|conv| {
            let peer_id = conv.peer.id.clone();
            let is_selected = selected_id.as_deref() == Some(peer_id.as_str());
            let time_str = conv
                .last_message_at_ms
                .map(format_timestamp_short)
                .unwrap_or_default();
            let preview = conv
                .last_message
                .clone()
                .unwrap_or_else(|| "点击开始聊天".to_string());
            let is_p2p_ready = matches!(
                app.state.p2p_status_by_peer.get(&peer_id),
                Some(PeerP2pStatus::DirectReady { .. })
            );

            div()
                .id(ElementId::Name(format!("conv-{}", peer_id).into()))
                .flex()
                .flex_row()
                .items_center()
                .gap_3()
                .px_3()
                .py(px(11.0))
                .cursor_pointer()
                .bg(if is_selected {
                    colors::c(colors::LIST_SELECTED)
                } else {
                    colors::c(colors::LIST_BG)
                })
                .hover(|s| {
                    if is_selected {
                        s
                    } else {
                        s.bg(colors::c(colors::LIST_HOVER))
                    }
                })
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.open_chat_with(peer_id.clone(), cx);
                }))
                .child(render_avatar(
                    &conv.peer.nickname,
                    conv.peer.avatar_color,
                    42.0,
                    Some(conv.peer.online),
                ))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .flex_1()
                        .min_w_0()
                        .gap_1()
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .justify_between()
                                .gap_1()
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap_1()
                                        .min_w_0()
                                        .child(
                                            div()
                                                .text_sm()
                                                .font_weight(FontWeight::MEDIUM)
                                                .text_color(colors::c(colors::TEXT_PRIMARY))
                                                .truncate()
                                                .child(conv.peer.nickname.clone()),
                                        )
                                        .when(is_p2p_ready, |el| {
                                            el.child(
                                                div()
                                                    .px(px(4.0))
                                                    .rounded(px(3.0))
                                                    .bg(colors::c(colors::WECHAT_GREEN_SOFT))
                                                    .text_size(px(9.0))
                                                    .text_color(colors::c(colors::WECHAT_GREEN))
                                                    .child("P2P"),
                                            )
                                        }),
                                )
                                .child(
                                    div()
                                        .flex_shrink_0()
                                        .text_size(px(11.0))
                                        .text_color(colors::c(colors::TEXT_MUTED))
                                        .child(time_str),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .justify_between()
                                .gap_2()
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .text_xs()
                                        .text_color(colors::c(colors::TEXT_SECONDARY))
                                        .truncate()
                                        .child(preview),
                                )
                                .when(conv.unread_count > 0, |el| {
                                    el.child(
                                        div()
                                            .flex_shrink_0()
                                            .min_w(px(18.0))
                                            .h(px(18.0))
                                            .px_1()
                                            .rounded_full()
                                            .bg(colors::c(colors::BADGE_RED))
                                            .flex()
                                            .items_center()
                                            .justify_center()
                                            .text_size(px(10.0))
                                            .font_weight(FontWeight::BOLD)
                                            .text_color(rgb(0xFFFFFF))
                                            .child(conv.unread_count.to_string()),
                                    )
                                }),
                        ),
                )
        }))
        .into_any_element()
}

fn render_contacts_list(
    app: &mut ChatApp,
    filter: &str,
    cx: &mut Context<ChatApp>,
) -> impl IntoElement {
    let pending_reqs = app.state.pending_incoming_requests();
    let subview = app.state.contacts_subview.clone();

    let friends: Vec<_> = app
        .state
        .friends
        .iter()
        .filter(|f| {
            filter.is_empty()
                || f.user.nickname.to_lowercase().contains(filter)
                || f.user.username.to_lowercase().contains(filter)
        })
        .cloned()
        .collect();

    div()
        .flex()
        .flex_col()
        // Section: 新的朋友
        .child(section_label("新的朋友"))
        .child(
            div()
                .id("contact-new-friends")
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .px_3()
                .py(px(10.0))
                .cursor_pointer()
                .bg(if subview == ContactsSubView::NewFriends {
                    colors::c(colors::LIST_SELECTED)
                } else {
                    colors::c(colors::LIST_BG)
                })
                .hover(|s| s.bg(colors::c(colors::LIST_HOVER)))
                .on_click(cx.listener(|this, _, _, cx| {
                    this.state.contacts_subview = ContactsSubView::NewFriends;
                    cx.notify();
                }))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_3()
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .justify_center()
                                .w(px(36.0))
                                .h(px(36.0))
                                .rounded(px(6.0))
                                .bg(colors::c(colors::WARN_AMBER))
                                .child(
                                    Icon::new(IconName::UserCheck)
                                        .size(px(18.0))
                                        .text_color(rgb(0xFFFFFF)),
                                ),
                        )
                        .child(div().text_sm().child("新的朋友")),
                )
                .when(pending_reqs > 0, |el| {
                    el.child(
                        div()
                            .min_w(px(18.0))
                            .h(px(18.0))
                            .px_1()
                            .rounded_full()
                            .bg(colors::c(colors::BADGE_RED))
                            .flex()
                            .items_center()
                            .justify_center()
                            .text_size(px(10.0))
                            .font_weight(FontWeight::BOLD)
                            .text_color(rgb(0xFFFFFF))
                            .child(pending_reqs.to_string()),
                    )
                }),
        )
        // Row: 添加朋友
        .child(
            div()
                .id("contact-add-friend")
                .flex()
                .flex_row()
                .items_center()
                .gap_3()
                .px_3()
                .py(px(10.0))
                .cursor_pointer()
                .bg(if subview == ContactsSubView::AddFriend {
                    colors::c(colors::LIST_SELECTED)
                } else {
                    colors::c(colors::LIST_BG)
                })
                .hover(|s| s.bg(colors::c(colors::LIST_HOVER)))
                .on_click(cx.listener(|this, _, _, cx| {
                    this.state.contacts_subview = ContactsSubView::AddFriend;
                    this.trigger_user_search(cx);
                    cx.notify();
                }))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_center()
                        .w(px(36.0))
                        .h(px(36.0))
                        .rounded(px(6.0))
                        .bg(colors::c(colors::WECHAT_GREEN))
                        .child(
                            Icon::new(IconName::UserPlus)
                                .size(px(18.0))
                                .text_color(rgb(0xFFFFFF)),
                        ),
                )
                .child(div().text_sm().child("添加朋友")),
        )
        // Section: 联系人
        .child(section_label(&format!("联系人 ({})", friends.len())))
        .children(friends.into_iter().map(|friend| {
            let uid = friend.user.id.clone();
            let is_sel = subview == ContactsSubView::FriendDetail(uid.clone());
            div()
                .id(ElementId::Name(format!("friend-{}", uid).into()))
                .flex()
                .flex_row()
                .items_center()
                .gap_3()
                .px_3()
                .py(px(9.0))
                .cursor_pointer()
                .bg(if is_sel {
                    colors::c(colors::LIST_SELECTED)
                } else {
                    colors::c(colors::LIST_BG)
                })
                .hover(|s| s.bg(colors::c(colors::LIST_HOVER)))
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.state.contacts_subview = ContactsSubView::FriendDetail(uid.clone());
                    cx.notify();
                }))
                .child(render_avatar(
                    &friend.user.nickname,
                    friend.user.avatar_color,
                    36.0,
                    Some(friend.user.online),
                ))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .min_w_0()
                        .child(
                            div()
                                .text_sm()
                                .text_color(colors::c(colors::TEXT_PRIMARY))
                                .truncate()
                                .child(friend.display_name().to_string()),
                        )
                        .child(
                            div()
                                .text_size(px(11.0))
                                .text_color(colors::c(colors::TEXT_MUTED))
                                .child(if friend.user.online {
                                    "在线"
                                } else {
                                    "离线"
                                }),
                        ),
                )
        }))
}

fn section_label(text: &str) -> impl IntoElement {
    div()
        .px_3()
        .pt_3()
        .pb_1()
        .text_size(px(11.0))
        .font_weight(FontWeight::MEDIUM)
        .text_color(colors::c(colors::TEXT_MUTED))
        .child(text.to_string())
}
