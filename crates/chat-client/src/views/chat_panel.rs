use crate::app_state::{
    FileTransferItem, FileTransferStatus, PeerP2pStatus, TimelineItem, TransferDirection,
};
use crate::theme::{
    colors, file_badge_meta, format_speed, format_timestamp_short, render_avatar,
};
use crate::views::root::ChatApp;
use chat_protocol::{UserProfile, format_bytes};
use gpui_kit::assets::IconName;
use gpui_kit::component::button::{Button, ButtonCustomVariant, ButtonVariants as _};
use gpui_kit::component::input::Textarea;
use gpui_kit::component::scroll::ScrollableElement;
use gpui_kit::component::{Disableable as _, Icon, Sizable as _};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

pub fn render_chat_panel(
    app: &mut ChatApp,
    _window: &mut Window,
    cx: &mut Context<ChatApp>,
) -> impl IntoElement {
    let Some(peer_id) = app.state.selected_chat_peer_id.clone() else {
        return render_empty_chat_placeholder().into_any_element();
    };
    let Some(peer) = app.state.find_peer(&peer_id).cloned() else {
        return render_empty_chat_placeholder().into_any_element();
    };
    let me = app.state.me.clone().unwrap();
    let p2p_status = app
        .state
        .p2p_status_by_peer
        .get(&peer_id)
        .cloned()
        .unwrap_or(PeerP2pStatus::Unknown);
    let is_punching = matches!(p2p_status, PeerP2pStatus::Punching(_));
    let is_sending = app.state.is_sending_to(&peer_id);
    let timeline = app.state.merged_timeline(&peer_id);
    let nat_blocked = app.state.simulate_nat_block;

    let send_btn_style = ButtonCustomVariant::new(cx)
        .color(colors::c(colors::WECHAT_GREEN).into())
        .foreground(rgb(0xFFFFFF).into())
        .hover(colors::c(colors::WECHAT_GREEN_HOVER).into())
        .active(colors::c(0x05964B).into());

    div()
        .flex()
        .flex_col()
        .flex_1()
        .min_w_0()
        .h_full()
        .bg(colors::c(colors::CHAT_BG))
        // Top header bar: Peer nickname + online badge + P2P direct status + probe button
        .child(render_chat_header(&peer, &p2p_status, cx))
        // Scrollable message + P2P file transfer timeline.
        // Place `.vertical_scrollbar(...)` on a stationary `.relative()` wrapper outside
        // `overflow_y_scroll()`, otherwise GPUI shifts the scrollbar overlay by `scroll_offset`
        // together with scrolled messages and breaks thumb progress and dragging.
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
                        .id("chat-timeline-scroll")
                        .flex_1()
                        .min_h_0()
                        .w_full()
                        .flex()
                        .flex_col()
                        .overflow_y_scroll()
                        .restrict_scroll_to_axis()
                        .track_scroll(&app.chat_scroll)
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .flex_none()
                                .w_full()
                                .gap_4()
                                .px_6()
                                .py_5()
                                .children(timeline.into_iter().map(|item| {
                                    render_timeline_item(item, &me, &peer, cx).into_any_element()
                                })),
                        ),
                )
                .vertical_scrollbar(&app.chat_scroll),
        )
        // Bottom WeChat-style composer area
        .child(
            div()
                .flex()
                .flex_col()
                .flex_shrink_0()
                .h(px(168.0))
                .bg(colors::c(colors::COMPOSER_BG))
                .border_t_1()
                .border_color(colors::c(colors::BORDER))
                // Toolbar row
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .px_4()
                        .pt_2()
                        .pb_1()
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_2()
                                .child(
                                    Button::new("btn-send-file")
                                        .ghost()
                                        .small()
                                        .icon(IconName::Paperclip)
                                        .label("发送文件 (自动P2P打洞)")
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.pick_and_send_file(cx);
                                        })),
                                )
                                .child(
                                    Button::new("btn-probe-p2p")
                                        .ghost()
                                        .small()
                                        .icon(IconName::Radio)
                                        .loading(is_punching)
                                        .disabled(is_punching)
                                        .label(if is_punching {
                                            "正在探测..."
                                        } else {
                                            "探测直连"
                                        })
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.probe_current_peer_p2p(cx);
                                        })),
                                ),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(if nat_blocked {
                                    colors::c(colors::WARN_AMBER)
                                } else {
                                    colors::c(colors::TEXT_MUTED)
                                })
                                .child(if nat_blocked {
                                    "⚠ 模拟 NAT 阻断中（无法直连传文件，仅普通消息走服务器）"
                                } else {
                                    "文字走服务器 · 文件自动打洞直连"
                                }),
                        ),
                )
                // Multi-line Textarea (supports Chinese IME, Enter to send, Shift+Enter newline)
                .child(
                    div()
                        .flex_1()
                        .min_h_0()
                        .px_3()
                        .child(
                            Textarea::new(&app.chat_composer)
                                .appearance(false)
                                .bordered(false),
                        ),
                )
                // Bottom action row with WeChat green Send button
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .px_4()
                        .pb_3()
                        .child(
                            div()
                                .text_size(px(11.0))
                                .text_color(if is_sending {
                                    colors::c(colors::WECHAT_GREEN)
                                } else {
                                    colors::c(colors::TEXT_MUTED)
                                })
                                .child(if is_sending {
                                    "消息发送中，等待服务器确认..."
                                } else {
                                    "Enter 发送，Shift + Enter 换行"
                                }),
                        )
                        .child(
                            Button::new("btn-send-text")
                                .custom(send_btn_style)
                                .small()
                                .loading(is_sending)
                                .label(if is_sending { "发送中..." } else { "发送(S)" })
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.send_current_text(window, cx);
                                })),
                        ),
                ),
        )
        .into_any_element()
}

fn render_empty_chat_placeholder() -> impl IntoElement {
    div()
        .flex()
        .flex_col()
        .flex_1()
        .h_full()
        .items_center()
        .justify_center()
        .gap_3()
        .bg(colors::c(colors::CHAT_BG))
        .child(
            Icon::new(IconName::MessageSquare)
                .size(px(48.0))
                .text_color(colors::c(0xD0D0D0)),
        )
        .child(
            div()
                .text_sm()
                .text_color(colors::c(colors::TEXT_MUTED))
                .child("选择一个好友开始聊天，或点击通讯录添加新好友"),
        )
}

fn render_chat_header(
    peer: &UserProfile,
    p2p_status: &PeerP2pStatus,
    cx: &mut Context<ChatApp>,
) -> impl IntoElement {
    let (badge_bg, badge_fg, badge_text) = match p2p_status {
        PeerP2pStatus::Unknown => (
            0xECECEC,
            colors::TEXT_SECONDARY,
            "未探测直连 · 发文件时自动打洞".to_string(),
        ),
        PeerP2pStatus::Punching(stage) => (
            colors::WARN_BG,
            colors::WARN_AMBER,
            format!("🔄 {}", stage),
        ),
        PeerP2pStatus::DirectReady {
            peer_addr,
            rtt_ms,
            strategy,
        } => (
            colors::WECHAT_GREEN_SOFT,
            0x137A3F,
            format!("⚡ P2P 直连已保持·{} ({} · {}ms)", strategy, peer_addr, rtt_ms),
        ),
        PeerP2pStatus::Unreachable { .. } => (
            colors::ERR_BG,
            colors::ERR_RED,
            "无法直连 · 仅支持服务器文字消息".to_string(),
        ),
    };

    div()
        .flex()
        .flex_row()
        .items_center()
        .justify_between()
        .flex_shrink_0()
        .h(px(56.0))
        .px_5()
        .bg(colors::c(colors::HEADER_BG))
        .border_b_1()
        .border_color(colors::c(colors::BORDER))
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap_2()
                .child(
                    div()
                        .text_base()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(colors::c(colors::TEXT_PRIMARY))
                        .child(peer.nickname.clone()),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_1()
                        .px_2()
                        .py(px(2.0))
                        .rounded_full()
                        .bg(if peer.online {
                            colors::c(colors::WECHAT_GREEN_SOFT)
                        } else {
                            colors::c(0xEAEAEA)
                        })
                        .child(
                            div()
                                .w(px(6.0))
                                .h(px(6.0))
                                .rounded_full()
                                .bg(if peer.online {
                                    colors::c(colors::WECHAT_GREEN)
                                } else {
                                    colors::c(0xA3A3A3)
                                }),
                        )
                        .child(
                            div()
                                .text_size(px(11.0))
                                .text_color(if peer.online {
                                    colors::c(0x137A3F)
                                } else {
                                    colors::c(colors::TEXT_MUTED)
                                })
                                .child(if peer.online { "在线" } else { "离线" }),
                        ),
                ),
        )
        .child(
            div()
                .id("header-p2p-badge")
                .cursor_pointer()
                .px(px(10.0))
                .py(px(4.0))
                .rounded_full()
                .bg(colors::c(badge_bg))
                .text_xs()
                .font_weight(FontWeight::MEDIUM)
                .text_color(colors::c(badge_fg))
                .on_click(cx.listener(|this, _, _, cx| {
                    this.probe_current_peer_p2p(cx);
                }))
                .child(badge_text),
        )
}

fn render_timeline_item(
    item: TimelineItem,
    me: &UserProfile,
    peer: &UserProfile,
    cx: &mut Context<ChatApp>,
) -> impl IntoElement {
    match item {
        TimelineItem::Notice(notice) => {
            let (bg, fg) = if notice.is_warning {
                (colors::WARN_BG, 0xA85B00)
            } else {
                (0xE6E6E6, colors::TEXT_SECONDARY)
            };
            div()
                .flex()
                .justify_center()
                .w_full()
                .child(
                    div()
                        .px_3()
                        .py(px(4.0))
                        .rounded(px(4.0))
                        .bg(colors::c(bg))
                        .text_xs()
                        .text_color(colors::c(fg))
                        .max_w(px(520.0))
                        .child(notice.text),
                )
                .into_any_element()
        }
        TimelineItem::Text(msg) => {
            let is_me = msg.from_user_id == me.id;
            let sender = if is_me { me } else { peer };
            let time_str = format_timestamp_short(msg.created_at_ms);

            let bubble = div()
                .flex()
                .flex_col()
                .gap_1()
                .max_w(px(440.0))
                .child(
                    div()
                        .px(px(12.0))
                        .py(px(9.0))
                        .rounded(px(6.0))
                        .bg(if is_me {
                            colors::c(colors::BUBBLE_SELF)
                        } else {
                            colors::c(colors::BUBBLE_PEER)
                        })
                        .when(!is_me, |el| {
                            el.border_1().border_color(colors::c(0xEAEAEA))
                        })
                        .text_sm()
                        .text_color(colors::c(colors::TEXT_PRIMARY))
                        .child(msg.content),
                )
                .child(
                    div()
                        .flex()
                        .when(is_me, |el| el.justify_end())
                        .text_size(px(10.0))
                        .text_color(colors::c(colors::TEXT_MUTED))
                        .child(format!("{} · 服务器消息", time_str)),
                );

            let make_avatar = || render_avatar(&sender.nickname, sender.avatar_color, 36.0, None);
            div()
                .flex()
                .flex_row()
                .items_start()
                .gap_3()
                .w_full()
                .when(is_me, |el| el.justify_end())
                .when(!is_me, |el| el.child(make_avatar()))
                .child(bubble)
                .when(is_me, |el| el.child(make_avatar()))
                .into_any_element()
        }
        TimelineItem::File(transfer) => {
            let is_me = transfer.direction == TransferDirection::Outgoing;
            let sender = if is_me { me } else { peer };
            let make_avatar = || render_avatar(&sender.nickname, sender.avatar_color, 36.0, None);
            let card = render_file_card(transfer, cx);

            div()
                .flex()
                .flex_row()
                .items_start()
                .gap_3()
                .w_full()
                .when(is_me, |el| el.justify_end())
                .when(!is_me, |el| el.child(make_avatar()))
                .child(card)
                .when(is_me, |el| el.child(make_avatar()))
                .into_any_element()
        }
    }
}

/// WeChat-style File Transfer Card showing P2P hole-punching state, live progress,
/// Accept/Reject controls, Open-in-Finder, or clear "Direct Unavailable" fallback notice.
fn is_mid_transfer_failure(reason: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "直连发送文件中断",
        "接收文件失败",
        "对方文件校验失败",
        "等待对方完成确认",
        "等待对方校验确认",
        "本地文件",
        "文件大小不匹配",
        "文件 SHA-256",
        "发送方连接已断开",
        "等待对方确认时连接中断",
        "对方长时间未响应",
    ];
    PREFIXES.iter().any(|p| reason.starts_with(p))
}

fn render_file_card(transfer: FileTransferItem, cx: &mut Context<ChatApp>) -> impl IntoElement {
    let (ext_label, ext_color) = file_badge_meta(&transfer.file_name);
    let size_text = format_bytes(transfer.file_size);
    let tid = transfer.transfer_id.clone();
    let peer_id = transfer.peer_user_id.clone();
    let is_incoming = transfer.direction == TransferDirection::Incoming;
    let time_str = format_timestamp_short(transfer.created_at_ms);

    let accept_style = ButtonCustomVariant::new(cx)
        .color(colors::c(colors::WECHAT_GREEN).into())
        .foreground(rgb(0xFFFFFF).into())
        .hover(colors::c(colors::WECHAT_GREEN_HOVER).into())
        .active(colors::c(0x05964B).into());

    let (footer_text, footer_color) = match &transfer.status {
        FileTransferStatus::FailedDirectUnavailable { reason } => {
            if is_mid_transfer_failure(reason) {
                ("P2P 直连传输失败 · 未经服务器中转", colors::ERR_RED)
            } else {
                ("P2P 打洞失败 · 未经服务器中转", colors::ERR_RED)
            }
        }
        FileTransferStatus::Cancelled { .. } => {
            ("传输已取消 · 未经服务器中转", colors::TEXT_MUTED)
        }
        _ => ("P2P QUIC 端到端直连 · 不消耗服务器流量", colors::TEXT_MUTED),
    };

    let status_body: AnyElement = match &transfer.status {
        FileTransferStatus::Punching(stage) => {
            let tid_cancel = tid.clone();
            let peer_cancel = peer_id.clone();
            div()
                .flex()
                .flex_col()
                .gap_2()
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .px_2()
                        .py(px(5.0))
                        .rounded(px(4.0))
                        .bg(colors::c(colors::WARN_BG))
                        .text_xs()
                        .text_color(colors::c(0xA85B00))
                        .child(format!("🔄 {}", stage)),
                )
                .when(!is_incoming, |el| {
                    el.child(
                        div().flex().justify_end().child(
                            Button::new(ElementId::Name(
                                format!("cancel-punch-{}", tid_cancel).into(),
                            ))
                            .secondary()
                            .xsmall()
                            .label("取消发送")
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.cancel_file_transfer(
                                    peer_cancel.clone(),
                                    tid_cancel.clone(),
                                    cx,
                                );
                            })),
                        ),
                    )
                })
                .into_any_element()
        }

        FileTransferStatus::WaitingAccept { peer_addr } => {
            if is_incoming {
                let tid_yes = tid.clone();
                let tid_no = tid.clone();
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(
                        div()
                            .text_xs()
                            .text_color(colors::c(0x137A3F))
                            .child(format!("⚡ 已建立 P2P 直连 ({})，请确认接收", peer_addr)),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .gap_2()
                            .child(
                                Button::new(ElementId::Name(format!("accept-{}", tid_yes).into()))
                                    .custom(accept_style)
                                    .xsmall()
                                    .icon(IconName::Download)
                                    .label("接收文件")
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.respond_incoming_file(tid_yes.clone(), true, cx);
                                    })),
                            )
                            .child(
                                Button::new(ElementId::Name(format!("reject-{}", tid_no).into()))
                                    .secondary()
                                    .xsmall()
                                    .label("拒绝")
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.respond_incoming_file(tid_no.clone(), false, cx);
                                    })),
                            ),
                    )
                    .into_any_element()
            } else {
                let tid_cancel = tid.clone();
                let peer_cancel = peer_id.clone();
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(
                        div()
                            .px_2()
                            .py(px(5.0))
                            .rounded(px(4.0))
                            .bg(colors::c(colors::WECHAT_GREEN_SOFT))
                            .text_xs()
                            .text_color(colors::c(0x137A3F))
                            .child(format!("⚡ P2P 直连成功 ({}) · 等待对方接收...", peer_addr)),
                    )
                    .child(
                        div().flex().justify_end().child(
                            Button::new(ElementId::Name(
                                format!("cancel-wait-{}", tid_cancel).into(),
                            ))
                            .secondary()
                            .xsmall()
                            .label("取消发送")
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.cancel_file_transfer(
                                    peer_cancel.clone(),
                                    tid_cancel.clone(),
                                    cx,
                                );
                            })),
                        ),
                    )
                    .into_any_element()
            }
        }

        FileTransferStatus::Transferring {
            transferred_bytes,
            speed_bps,
        } => {
            let pct = if transfer.file_size == 0 {
                100.0
            } else {
                ((*transferred_bytes as f64 / transfer.file_size as f64) * 100.0).clamp(0.0, 100.0)
            };
            let bar_w = (244.0 * (pct / 100.0)) as f32;
            let tid_cancel = tid.clone();
            let peer_cancel = peer_id.clone();
            div()
                .flex()
                .flex_col()
                .gap_2()
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap_1()
                        .child(
                            div()
                                .w(px(244.0))
                                .h(px(6.0))
                                .rounded_full()
                                .bg(colors::c(0xE8E8E8))
                                .child(
                                    div()
                                        .w(px(bar_w))
                                        .h_full()
                                        .rounded_full()
                                        .bg(colors::c(colors::WECHAT_GREEN)),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .justify_between()
                                .text_size(px(11.0))
                                .text_color(colors::c(colors::TEXT_SECONDARY))
                                .child(format!(
                                    "{:.0}% · {}/{}",
                                    pct,
                                    format_bytes(*transferred_bytes),
                                    size_text
                                ))
                                .child(format_speed(*speed_bps)),
                        ),
                )
                .child(
                    div().flex().justify_end().child(
                        Button::new(ElementId::Name(
                            format!("cancel-xfer-{}", tid_cancel).into(),
                        ))
                        .secondary()
                        .xsmall()
                        .label("取消传输")
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.cancel_file_transfer(
                                peer_cancel.clone(),
                                tid_cancel.clone(),
                                cx,
                            );
                        })),
                    ),
                )
                .into_any_element()
        }

        FileTransferStatus::Completed { saved_path } => {
            let open_target = saved_path
                .clone()
                .or_else(|| transfer.local_source_path.clone());
            div()
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_2()
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_1()
                        .text_xs()
                        .text_color(colors::c(0x137A3F))
                        .child(
                            Icon::new(IconName::CircleCheck)
                                .size(px(14.0))
                                .text_color(colors::c(colors::WECHAT_GREEN)),
                        )
                        .child(if is_incoming {
                            "直连接收完成 · 校验通过"
                        } else {
                            "直连发送完成 · 校验通过"
                        }),
                )
                .when_some(open_target, |el, path| {
                    let dir = path
                        .parent()
                        .map(|p| p.to_path_buf())
                        .unwrap_or(path.clone());
                    let open_id = format!("open-dir-{}", tid);
                    el.child(
                        div()
                            .id(ElementId::Name(open_id.into()))
                            .cursor_pointer()
                            .text_xs()
                            .text_color(colors::c(colors::INFO_BLUE))
                            .on_click(move |_, _, _| {
                                let _ = open::that(&dir);
                            })
                            .child("打开目录"),
                    )
                })
                .into_any_element()
        }

        FileTransferStatus::Rejected { reason } => div()
            .text_xs()
            .text_color(colors::c(colors::TEXT_SECONDARY))
            .child(format!("已拒绝：{}", reason))
            .into_any_element(),

        FileTransferStatus::Cancelled { reason } => div()
            .flex()
            .items_center()
            .gap_1()
            .px_2()
            .py(px(5.0))
            .rounded(px(4.0))
            .bg(colors::c(0xF3F3F3))
            .text_xs()
            .text_color(colors::c(colors::TEXT_SECONDARY))
            .child(
                Icon::new(IconName::CircleX)
                    .size(px(13.0))
                    .text_color(colors::c(colors::TEXT_MUTED)),
            )
            .child(format!("传输已取消 · {}", reason))
            .into_any_element(),

        FileTransferStatus::FailedDirectUnavailable { reason } => {
            let title = if is_mid_transfer_failure(reason) {
                "直连传输中断"
            } else {
                "无法直连，文件传输已中止"
            };
            div()
                .flex()
                .flex_col()
                .gap_1()
                .px_2()
                .py(px(6.0))
                .rounded(px(4.0))
                .bg(colors::c(colors::ERR_BG))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_1()
                        .text_xs()
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(colors::c(colors::ERR_RED))
                        .child(
                            Icon::new(IconName::CircleX)
                                .size(px(13.0))
                                .text_color(colors::c(colors::ERR_RED)),
                        )
                        .child(title),
                )
                .child(
                    div()
                        .text_size(px(11.0))
                        .text_color(colors::c(0xA63A3E))
                        .child(reason.clone()),
                )
                .into_any_element()
        }
    };

    div()
        .flex()
        .flex_col()
        .gap_1()
        .child(
            div()
                .flex()
                .flex_col()
                .w(px(276.0))
                .rounded(px(6.0))
                .bg(rgb(0xFFFFFF))
                .border_1()
                .border_color(colors::c(colors::BORDER))
                .overflow_hidden()
                // File info header
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_start()
                        .justify_between()
                        .gap_3()
                        .p_3()
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .flex_1()
                                .min_w_0()
                                .gap_1()
                                .child(
                                    div()
                                        .text_sm()
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(colors::c(colors::TEXT_PRIMARY))
                                        .truncate()
                                        .child(transfer.file_name),
                                )
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(colors::c(colors::TEXT_SECONDARY))
                                        .child(size_text),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .justify_center()
                                .flex_shrink_0()
                                .w(px(42.0))
                                .h(px(46.0))
                                .rounded(px(6.0))
                                .bg(colors::c(ext_color))
                                .text_size(px(11.0))
                                .font_weight(FontWeight::BOLD)
                                .text_color(rgb(0xFFFFFF))
                                .child(ext_label),
                        ),
                )
                // Dynamic status body
                .child(div().px_3().pb_3().child(status_body))
                // Footer strip
                .child(
                    div()
                        .px_3()
                        .py(px(5.0))
                        .bg(colors::c(0xFAFAFA))
                        .border_t_1()
                        .border_color(colors::c(0xF0F0F0))
                        .text_size(px(10.0))
                        .text_color(colors::c(footer_color))
                        .child(footer_text),
                ),
        )
        .child(
            div()
                .flex()
                .when(!is_incoming, |el| el.justify_end())
                .text_size(px(10.0))
                .text_color(colors::c(colors::TEXT_MUTED))
                .child(time_str),
        )
}
