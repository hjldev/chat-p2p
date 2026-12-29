use crate::app_state::ContactsSubView;
use crate::theme::{colors, format_timestamp_short, render_avatar};
use crate::views::root::ChatApp;
use chat_protocol::FriendRequestStatus;
use gpui_kit::assets::IconName;
use gpui_kit::component::button::{Button, ButtonCustomVariant, ButtonVariants as _};
use gpui_kit::component::input::Input;
use gpui_kit::component::scroll::ScrollableElement;
use gpui_kit::component::Sizable as _;
use gpui_kit::*;

pub fn render_contacts_panel(
    app: &mut ChatApp,
    _window: &mut Window,
    cx: &mut Context<ChatApp>,
) -> impl IntoElement {
    match app.state.contacts_subview.clone() {
        ContactsSubView::NewFriends => render_new_friends_view(app, cx).into_any_element(),
        ContactsSubView::AddFriend => render_add_friend_view(app, cx).into_any_element(),
        ContactsSubView::FriendDetail(uid) => {
            render_friend_detail_view(app, &uid, cx).into_any_element()
        }
    }
}

fn render_new_friends_view(app: &mut ChatApp, cx: &mut Context<ChatApp>) -> impl IntoElement {
    let me_id = app
        .state
        .me
        .as_ref()
        .map(|m| m.id.clone())
        .unwrap_or_default();
    let requests = app.state.friend_requests.clone();

    let accept_style = ButtonCustomVariant::new(cx)
        .color(colors::c(colors::WECHAT_GREEN).into())
        .foreground(rgb(0xFFFFFF).into())
        .hover(colors::c(colors::WECHAT_GREEN_HOVER).into())
        .active(colors::c(0x05964B).into());

    div()
        .flex()
        .flex_col()
        .flex_1()
        .h_full()
        .bg(colors::c(colors::CHAT_BG))
        .child(panel_header("新的朋友"))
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
                        .id("new-friends-scroll")
                        .flex_1()
                        .min_h_0()
                        .w_full()
                        .flex()
                        .flex_col()
                        .overflow_y_scroll()
                        .restrict_scroll_to_axis()
                        .track_scroll(&app.contacts_scroll)
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .flex_none()
                                .w_full()
                                .child(if requests.is_empty() {
                    div()
                        .flex()
                        .flex_col()
                        .items_center()
                        .justify_center()
                        .py_16()
                        .gap_2()
                        .text_sm()
                        .text_color(colors::c(colors::TEXT_MUTED))
                        .child("暂无好友验证申请")
                        .into_any_element()
                } else {
                    div()
                        .flex()
                        .flex_col()
                        .gap_3()
                        .p_6()
                        .max_w(px(640.0))
                        .children(requests.into_iter().map(|req| {
                            let is_incoming = req.to_user.id == me_id;
                            let other = if is_incoming {
                                req.from_user.clone()
                            } else {
                                req.to_user.clone()
                            };
                            let req_id_ok = req.id.clone();
                            let req_id_no = req.id.clone();

                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .justify_between()
                                .gap_4()
                                .p_4()
                                .rounded(px(8.0))
                                .bg(rgb(0xFFFFFF))
                                .border_1()
                                .border_color(colors::c(colors::BORDER))
                                .child(
                                    div()
                                        .flex()
                                        .flex_row()
                                        .items_center()
                                        .gap_3()
                                        .min_w_0()
                                        .child(render_avatar(
                                            &other.nickname,
                                            other.avatar_color,
                                            44.0,
                                            Some(other.online),
                                        ))
                                        .child(
                                            div()
                                                .flex()
                                                .flex_col()
                                                .gap_1()
                                                .min_w_0()
                                                .child(
                                                    div()
                                                        .flex()
                                                        .items_center()
                                                        .gap_2()
                                                        .child(
                                                            div()
                                                                .text_sm()
                                                                .font_weight(FontWeight::SEMIBOLD)
                                                                .child(other.nickname.clone()),
                                                        )
                                                        .child(
                                                            div()
                                                                .text_xs()
                                                                .text_color(colors::c(
                                                                    colors::TEXT_MUTED,
                                                                ))
                                                                .child(format!(
                                                                    "@{} · {}",
                                                                    other.username,
                                                                    format_timestamp_short(
                                                                        req.created_at_ms
                                                                    )
                                                                )),
                                                        ),
                                                )
                                                .child(
                                                    div()
                                                        .text_xs()
                                                        .text_color(colors::c(
                                                            colors::TEXT_SECONDARY,
                                                        ))
                                                        .child(if is_incoming {
                                                            format!("验证消息：{}", req.greeting)
                                                        } else {
                                                            format!("我发送的申请：{}", req.greeting)
                                                        }),
                                                ),
                                        ),
                                )
                                .child(match (is_incoming, req.status) {
                                    (true, FriendRequestStatus::Pending) => div()
                                        .flex()
                                        .flex_row()
                                        .gap_2()
                                        .child(
                                            Button::new(ElementId::Name(
                                                format!("fr-accept-{}", req_id_ok).into(),
                                            ))
                                            .custom(accept_style)
                                            .small()
                                            .label("接受")
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.respond_friend_request(
                                                    req_id_ok.clone(),
                                                    true,
                                                    cx,
                                                );
                                            })),
                                        )
                                        .child(
                                            Button::new(ElementId::Name(
                                                format!("fr-reject-{}", req_id_no).into(),
                                            ))
                                            .secondary()
                                            .small()
                                            .label("拒绝")
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.respond_friend_request(
                                                    req_id_no.clone(),
                                                    false,
                                                    cx,
                                                );
                                            })),
                                        )
                                        .into_any_element(),
                                    (false, FriendRequestStatus::Pending) => div()
                                        .text_xs()
                                        .text_color(colors::c(colors::TEXT_MUTED))
                                        .child("等待验证")
                                        .into_any_element(),
                                    (_, FriendRequestStatus::Accepted) => div()
                                        .text_xs()
                                        .text_color(colors::c(colors::WECHAT_GREEN))
                                        .child("已添加")
                                        .into_any_element(),
                                    (_, FriendRequestStatus::Rejected) => div()
                                        .text_xs()
                                        .text_color(colors::c(colors::TEXT_MUTED))
                                        .child("已拒绝")
                                        .into_any_element(),
                                })
                        }))
                        .into_any_element()
                }),
                        ),
                )
                .vertical_scrollbar(&app.contacts_scroll),
        )
}

fn render_add_friend_view(app: &mut ChatApp, cx: &mut Context<ChatApp>) -> impl IntoElement {
    let results = app.state.search_results.clone();
    let searched = app.state.search_executed;

    let green_style = ButtonCustomVariant::new(cx)
        .color(colors::c(colors::WECHAT_GREEN).into())
        .foreground(rgb(0xFFFFFF).into())
        .hover(colors::c(colors::WECHAT_GREEN_HOVER).into())
        .active(colors::c(0x05964B).into());

    div()
        .flex()
        .flex_col()
        .flex_1()
        .h_full()
        .bg(colors::c(colors::CHAT_BG))
        .child(panel_header("添加朋友"))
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
                        .id("add-friend-scroll")
                        .flex_1()
                        .min_h_0()
                        .w_full()
                        .flex()
                        .flex_col()
                        .overflow_y_scroll()
                        .restrict_scroll_to_axis()
                        .track_scroll(&app.contacts_scroll)
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .flex_none()
                                .w_full()
                                .gap_4()
                                .p_6()
                                .max_w(px(640.0))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap_3()
                        .p_4()
                        .rounded(px(8.0))
                        .bg(rgb(0xFFFFFF))
                        .border_1()
                        .border_color(colors::c(colors::BORDER))
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_2()
                                .child(
                                    div()
                                        .flex_1()
                                        .child(Input::new(&app.friend_search_input).cleanable(true)),
                                )
                                .child(
                                    Button::new("btn-search-users")
                                        .custom(green_style)
                                        .icon(IconName::Search)
                                        .label("搜索")
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.trigger_user_search(cx);
                                        })),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_2()
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(colors::c(colors::TEXT_SECONDARY))
                                        .child("验证附言："),
                                )
                                .child(
                                    div()
                                        .flex_1()
                                        .child(Input::new(&app.friend_greeting_input)),
                                ),
                        ),
                )
                .child(if results.is_empty() {
                    div()
                        .py_8()
                        .flex()
                        .justify_center()
                        .text_sm()
                        .text_color(colors::c(colors::TEXT_MUTED))
                        .child(if searched {
                            "未找到匹配的用户，请确认对方已注册"
                        } else {
                            "输入微信号/昵称点击搜索（留空可列出最近注册的用户）"
                        })
                        .into_any_element()
                } else {
                    div()
                        .flex()
                        .flex_col()
                        .gap_2()
                        .children(results.into_iter().map(|user| {
                            let uid = user.id.clone();
                            let is_friend = app.state.is_friend(&uid);
                            let has_pending = app.state.has_pending_request_with(&uid);

                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .justify_between()
                                .p_3()
                                .rounded(px(8.0))
                                .bg(rgb(0xFFFFFF))
                                .border_1()
                                .border_color(colors::c(colors::BORDER))
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap_3()
                                        .child(render_avatar(
                                            &user.nickname,
                                            user.avatar_color,
                                            42.0,
                                            Some(user.online),
                                        ))
                                        .child(
                                            div()
                                                .flex()
                                                .flex_col()
                                                .gap_1()
                                                .child(
                                                    div()
                                                        .text_sm()
                                                        .font_weight(FontWeight::SEMIBOLD)
                                                        .child(user.nickname.clone()),
                                                )
                                                .child(
                                                    div()
                                                        .text_xs()
                                                        .text_color(colors::c(
                                                            colors::TEXT_SECONDARY,
                                                        ))
                                                        .child(format!(
                                                            "微信号：@{} · {}",
                                                            user.username,
                                                            if user.online { "在线" } else { "离线" }
                                                        )),
                                                ),
                                        ),
                                )
                                .child(if is_friend {
                                    let uid_chat = uid.clone();
                                    Button::new(ElementId::Name(format!("go-chat-{}", uid).into()))
                                        .secondary()
                                        .small()
                                        .label("发消息")
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.open_chat_with(uid_chat.clone(), cx);
                                        }))
                                        .into_any_element()
                                } else if has_pending {
                                    div()
                                        .text_xs()
                                        .text_color(colors::c(colors::TEXT_MUTED))
                                        .child("已申请 / 待验证")
                                        .into_any_element()
                                } else {
                                    let uid_add = uid.clone();
                                    Button::new(ElementId::Name(format!("add-{}", uid).into()))
                                        .custom(green_style)
                                        .small()
                                        .icon(IconName::UserPlus)
                                        .label("加为好友")
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.send_friend_request(uid_add.clone(), cx);
                                        }))
                                        .into_any_element()
                                })
                        }))
                        .into_any_element()
                }),
                        ),
                )
                .vertical_scrollbar(&app.contacts_scroll),
        )
}

fn render_friend_detail_view(
    app: &mut ChatApp,
    uid: &str,
    cx: &mut Context<ChatApp>,
) -> impl IntoElement {
    let Some(friend) = app.state.friends.iter().find(|f| f.user.id == uid).cloned() else {
        return div()
            .flex_1()
            .flex()
            .items_center()
            .justify_center()
            .text_sm()
            .text_color(colors::c(colors::TEXT_MUTED))
            .child("请选择一位联系人")
            .into_any_element();
    };

    let green_style = ButtonCustomVariant::new(cx)
        .color(colors::c(colors::WECHAT_GREEN).into())
        .foreground(rgb(0xFFFFFF).into())
        .hover(colors::c(colors::WECHAT_GREEN_HOVER).into())
        .active(colors::c(0x05964B).into());

    let peer_id = friend.user.id.clone();

    div()
        .flex()
        .flex_col()
        .flex_1()
        .h_full()
        .bg(colors::c(colors::CHAT_BG))
        .child(panel_header("好友资料"))
        .child(
            div()
                .flex()
                .flex_col()
                .items_center()
                .pt_12()
                .px_6()
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .w(px(420.0))
                        .p_8()
                        .rounded(px(10.0))
                        .bg(rgb(0xFFFFFF))
                        .border_1()
                        .border_color(colors::c(colors::BORDER))
                        .gap_6()
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_4()
                                .pb_5()
                                .border_b_1()
                                .border_color(colors::c(0xF0F0F0))
                                .child(render_avatar(
                                    &friend.user.nickname,
                                    friend.user.avatar_color,
                                    64.0,
                                    Some(friend.user.online),
                                ))
                                .child(
                                    div()
                                        .flex()
                                        .flex_col()
                                        .gap_1()
                                        .child(
                                            div()
                                                .text_lg()
                                                .font_weight(FontWeight::BOLD)
                                                .child(friend.display_name().to_string()),
                                        )
                                        .child(
                                            div()
                                                .text_xs()
                                                .text_color(colors::c(colors::TEXT_SECONDARY))
                                                .child(format!("微信号：{}", friend.user.username)),
                                        )
                                        .child(
                                            div()
                                                .text_xs()
                                                .text_color(if friend.user.online {
                                                    colors::c(colors::WECHAT_GREEN)
                                                } else {
                                                    colors::c(colors::TEXT_MUTED)
                                                })
                                                .child(if friend.user.online {
                                                    "● 当前在线（支持 P2P 打洞传文件）"
                                                } else {
                                                    "○ 当前离线（仅支持服务器留言）"
                                                }),
                                        ),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .gap_4()
                                .text_sm()
                                .child(
                                    div()
                                        .w(px(72.0))
                                        .text_color(colors::c(colors::TEXT_MUTED))
                                        .child("个性签名"),
                                )
                                .child(
                                    div()
                                        .flex_1()
                                        .text_color(colors::c(colors::TEXT_PRIMARY))
                                        .child(friend.user.signature),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .justify_center()
                                .pt_2()
                                .child(
                                    Button::new("detail-send-msg")
                                        .custom(green_style)
                                        .w(px(180.0))
                                        .icon(IconName::MessageCircle)
                                        .label("发消息")
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.open_chat_with(peer_id.clone(), cx);
                                        })),
                                ),
                        ),
                ),
        )
        .into_any_element()
}

fn panel_header(title: &str) -> impl IntoElement {
    div()
        .flex()
        .items_center()
        .flex_shrink_0()
        .h(px(56.0))
        .px_6()
        .bg(colors::c(colors::HEADER_BG))
        .border_b_1()
        .border_color(colors::c(colors::BORDER))
        .text_base()
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(colors::c(colors::TEXT_PRIMARY))
        .child(title.to_string())
}
