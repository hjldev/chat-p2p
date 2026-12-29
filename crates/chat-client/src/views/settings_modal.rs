use crate::theme::colors;
use crate::views::root::ChatApp;
use gpui_kit::assets::IconName;
use gpui_kit::component::button::{Button, ButtonCustomVariant, ButtonVariants as _};
use gpui_kit::component::input::Input;
use gpui_kit::component::{Icon, Sizable as _};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

/// Modal dialog for dynamically viewing, saving, and switching the chat server address at runtime.
pub fn render_settings_modal(
    app: &mut ChatApp,
    _window: &mut Window,
    cx: &mut Context<ChatApp>,
) -> impl IntoElement {
    let current_server = app.state.current_server_addr.clone();
    let recent_servers = app.state.recent_servers.clone();
    let settings_error = app.state.settings_error.clone();
    let connected = app.state.connected;
    let reconnecting = app.state.reconnecting;
    let notifications_enabled = app.state.notifications_enabled;
    let notification_sound = app.state.notification_sound;
    let auto_login = app.state.auto_login;
    let nat_label = app.state.local_nat_type.label_zh();
    let local_port = app.state.local_udp_addr.map(|a| a.port());
    let reflexive = app.state.reflexive_addr;
    let config_path_display = app.config_path_display();

    let (status_dot, status_text, status_fg) = if connected {
        (colors::WECHAT_GREEN, "已连接", 0x137A3F)
    } else if reconnecting {
        (colors::WARN_AMBER, "重连中...", 0xA85B00)
    } else {
        (colors::ERR_RED, "未连接", colors::ERR_RED)
    };

    let green_style = ButtonCustomVariant::new(cx)
        .color(colors::c(colors::WECHAT_GREEN).into())
        .foreground(rgb(0xFFFFFF).into())
        .hover(colors::c(colors::WECHAT_GREEN_HOVER).into())
        .active(colors::c(0x05964B).into());

    div()
        .id("settings-modal-backdrop")
        .absolute()
        .inset_0()
        .flex()
        .items_center()
        .justify_center()
        .bg(rgba(0x00000066))
        .on_click(cx.listener(|this, _, _, cx| {
            this.close_settings_modal(cx);
        }))
        .child(
            div()
                .id("settings-modal-card")
                .flex()
                .flex_col()
                .w(px(470.0))
                .rounded(px(12.0))
                .bg(rgb(0xFFFFFF))
                .border_1()
                .border_color(colors::c(colors::BORDER))
                .shadow_lg()
                .overflow_hidden()
                // Absorb clicks inside the dialog card so they don't close the backdrop.
                .on_click(|_, _, cx| {
                    cx.stop_propagation();
                })
                // Header
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .px_5()
                        .py_4()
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
                                    Icon::new(IconName::Settings)
                                        .size(px(17.0))
                                        .text_color(colors::c(colors::WECHAT_GREEN)),
                                )
                                .child(
                                    div()
                                        .text_base()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(colors::c(colors::TEXT_PRIMARY))
                                        .child("服务器与网络设置"),
                                ),
                        )
                        .child(
                            div()
                                .id("settings-close-btn")
                                .flex()
                                .items_center()
                                .justify_center()
                                .w(px(26.0))
                                .h(px(26.0))
                                .rounded(px(6.0))
                                .cursor_pointer()
                                .hover(|s| s.bg(colors::c(0xE8E8E8)))
                                .text_sm()
                                .text_color(colors::c(colors::TEXT_SECONDARY))
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.close_settings_modal(cx);
                                }))
                                .child("✕"),
                        ),
                )
                // Body
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap_4()
                        .p_5()
                        // Current status summary box
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .gap_1()
                                .px_3()
                                .py(px(10.0))
                                .rounded(px(8.0))
                                .bg(colors::c(0xF7F8FA))
                                .border_1()
                                .border_color(colors::c(0xECEEF2))
                                .child(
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
                                                .gap_2()
                                                .min_w_0()
                                                .child(
                                                    div()
                                                        .w(px(8.0))
                                                        .h(px(8.0))
                                                        .flex_shrink_0()
                                                        .rounded_full()
                                                        .bg(colors::c(status_dot)),
                                                )
                                                .child(
                                                    div()
                                                        .text_xs()
                                                        .font_weight(FontWeight::MEDIUM)
                                                        .text_color(colors::c(status_fg))
                                                        .child(status_text),
                                                )
                                                .child(
                                                    div()
                                                        .text_xs()
                                                        .text_color(colors::c(colors::TEXT_PRIMARY))
                                                        .truncate()
                                                        .child(current_server),
                                                ),
                                        ),
                                )
                                .child(
                                    div()
                                        .text_size(px(11.0))
                                        .text_color(colors::c(colors::TEXT_MUTED))
                                        .child(match (reflexive, local_port) {
                                            (Some(r), Some(p)) => format!(
                                                "P2P 状态：{} · 外网 {} · 本地 UDP :{}",
                                                nat_label, r, p
                                            ),
                                            (None, Some(p)) => {
                                                format!("P2P 状态：{} · 本地 UDP :{}", nat_label, p)
                                            }
                                            _ => format!("P2P 状态：{}", nat_label),
                                        }),
                                ),
                        )
                        // Server address editor
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .gap_1()
                                .child(
                                    div()
                                        .text_xs()
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(colors::c(colors::TEXT_PRIMARY))
                                        .child("服务器地址（自动保存，下次启动无需重填）"),
                                )
                                .child(Input::new(&app.settings_server_input).cleanable(true))
                                .child(
                                    div()
                                        .text_size(px(11.0))
                                        .text_color(colors::c(colors::TEXT_MUTED))
                                        .child("格式：IP:端口 或 域名:端口（可选追加 #64位公钥指纹 锁定服务器身份）"),
                                ),
                        )
                        // Recent / saved server quick-select chips
                        .when(!recent_servers.is_empty(), |el| {
                            el.child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap_2()
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(colors::c(colors::TEXT_SECONDARY))
                                            .child("常用 / 历史服务器（点击填入）"),
                                    )
                                    .child(
                                        div()
                                            .flex()
                                            .flex_row()
                                            .flex_wrap()
                                            .gap_2()
                                            .children(recent_servers.into_iter().enumerate().map(
                                                |(idx, addr)| {
                                                    let addr_pick = addr.clone();
                                                    let addr_del = addr.clone();
                                                    div()
                                                        .flex()
                                                        .flex_row()
                                                        .items_center()
                                                        .gap_1()
                                                        .pl_2()
                                                        .pr_1()
                                                        .py(px(3.0))
                                                        .rounded(px(6.0))
                                                        .bg(colors::c(0xF2F3F5))
                                                        .border_1()
                                                        .border_color(colors::c(0xE2E5EA))
                                                        .child(
                                                            div()
                                                                .id(ElementId::Name(
                                                                    format!("recent-srv-{idx}")
                                                                        .into(),
                                                                ))
                                                                .cursor_pointer()
                                                                .text_xs()
                                                                .text_color(colors::c(
                                                                    colors::TEXT_PRIMARY,
                                                                ))
                                                                .hover(|s| {
                                                                    s.text_color(colors::c(
                                                                        colors::WECHAT_GREEN,
                                                                    ))
                                                                })
                                                                .on_click(cx.listener(
                                                                    move |this, _, window, cx| {
                                                                        this.fill_settings_server(
                                                                            addr_pick.clone(),
                                                                            window,
                                                                            cx,
                                                                        );
                                                                    },
                                                                ))
                                                                .child(addr),
                                                        )
                                                        .child(
                                                            div()
                                                                .id(ElementId::Name(
                                                                    format!("del-srv-{idx}").into(),
                                                                ))
                                                                .cursor_pointer()
                                                                .px_1()
                                                                .rounded(px(4.0))
                                                                .text_size(px(10.0))
                                                                .text_color(colors::c(
                                                                    colors::TEXT_MUTED,
                                                                ))
                                                                .hover(|s| {
                                                                    s.bg(colors::c(0xE2E5EA))
                                                                        .text_color(colors::c(
                                                                            colors::ERR_RED,
                                                                        ))
                                                                })
                                                                .on_click(cx.listener(
                                                                    move |this, _, _, cx| {
                                                                        this.remove_recent_server(
                                                                            &addr_del, cx,
                                                                        );
                                                                    },
                                                                ))
                                                                .child("✕"),
                                                        )
                                                },
                                            )),
                                    ),
                            )
                        })
                        // Validation error banner
                        .when_some(settings_error, |el, err| {
                            el.child(
                                div()
                                    .px_3()
                                    .py_2()
                                    .rounded(px(6.0))
                                    .bg(colors::c(colors::ERR_BG))
                                    .border_1()
                                    .border_color(colors::c(0xFFCCC7))
                                    .text_xs()
                                    .text_color(colors::c(colors::ERR_RED))
                                    .child(err),
                            )
                        })
                        // Notification & sound settings block
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .gap_2()
                                .p_3()
                                .rounded(px(8.0))
                                .bg(colors::c(0xF7F8FA))
                                .border_1()
                                .border_color(colors::c(0xECEEF2))
                                .child(
                                    div()
                                        .flex()
                                        .flex_row()
                                        .items_center()
                                        .justify_between()
                                        .child(
                                            div()
                                                .flex()
                                                .items_center()
                                                .gap_1()
                                                .text_xs()
                                                .font_weight(FontWeight::MEDIUM)
                                                .text_color(colors::c(colors::TEXT_PRIMARY))
                                                .child(
                                                    Icon::new(if notifications_enabled {
                                                        IconName::Bell
                                                    } else {
                                                        IconName::BellOff
                                                    })
                                                    .size(px(14.0))
                                                    .text_color(if notifications_enabled {
                                                        colors::c(colors::WECHAT_GREEN)
                                                    } else {
                                                        colors::c(colors::TEXT_MUTED)
                                                    }),
                                                )
                                                .child("登录与消息提醒设置"),
                                        )
                                        .child(
                                            Button::new("settings-test-notify")
                                                .ghost()
                                                .xsmall()
                                                .label("测试提醒")
                                                .on_click(cx.listener(|this, _, window, cx| {
                                                    this.trigger_test_notification(window, cx);
                                                })),
                                        ),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .flex_row()
                                        .flex_wrap()
                                        .items_center()
                                        .gap_2()
                                        .child(toggle_pill(
                                            "toggle-auto-login",
                                            IconName::UserCheck,
                                            if auto_login {
                                                "自动登录：已开"
                                            } else {
                                                "自动登录：已关"
                                            },
                                            auto_login,
                                            cx.listener(|this, _, _, cx| {
                                                this.toggle_auto_login(cx);
                                            }),
                                        ))
                                        .child(toggle_pill(
                                            "toggle-desktop-notify",
                                            if notifications_enabled {
                                                IconName::Bell
                                            } else {
                                                IconName::BellOff
                                            },
                                            if notifications_enabled {
                                                "弹窗提醒：已开"
                                            } else {
                                                "弹窗提醒：已关"
                                            },
                                            notifications_enabled,
                                            cx.listener(|this, _, _, cx| {
                                                this.toggle_notifications_enabled(cx);
                                            }),
                                        ))
                                        .child(toggle_pill(
                                            "toggle-sound-notify",
                                            if notification_sound {
                                                IconName::Volume2
                                            } else {
                                                IconName::VolumeX
                                            },
                                            if notification_sound {
                                                "提示音：已开"
                                            } else {
                                                "提示音：静音"
                                            },
                                            notification_sound,
                                            cx.listener(|this, _, _, cx| {
                                                this.toggle_notification_sound(cx);
                                            }),
                                        )),
                                ),
                        )
                        // Config file path note
                        .child(
                            div()
                                .text_size(px(10.0))
                                .text_color(colors::c(colors::TEXT_MUTED))
                                .truncate()
                                .child(format!("配置文件：{}", config_path_display)),
                        ),
                )
                // Footer action buttons
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_end()
                        .gap_2()
                        .px_5()
                        .py_3()
                        .bg(colors::c(0xFAFAFA))
                        .border_t_1()
                        .border_color(colors::c(colors::BORDER))
                        .child(
                            Button::new("settings-cancel")
                                .ghost()
                                .small()
                                .label("取消")
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.close_settings_modal(cx);
                                })),
                        )
                        .child(
                            Button::new("settings-save-only")
                                .secondary()
                                .small()
                                .label("仅保存")
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.apply_server_settings(false, window, cx);
                                })),
                        )
                        .child(
                            Button::new("settings-save-switch")
                                .custom(green_style)
                                .small()
                                .label("保存并切换连接")
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.apply_server_settings(true, window, cx);
                                })),
                        ),
                ),
        )
}

fn toggle_pill(
    id: &'static str,
    icon: IconName,
    label: &'static str,
    enabled: bool,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    div()
        .id(id)
        .flex()
        .flex_row()
        .items_center()
        .gap_1()
        .px(px(10.0))
        .py(px(5.0))
        .rounded(px(6.0))
        .cursor_pointer()
        .border_1()
        .bg(if enabled {
            colors::c(colors::WECHAT_GREEN_SOFT)
        } else {
            rgb(0xFFFFFF)
        })
        .border_color(if enabled {
            colors::c(0xB7EB8F)
        } else {
            colors::c(colors::BORDER)
        })
        .hover(|s| s.border_color(colors::c(colors::WECHAT_GREEN)))
        .on_click(on_click)
        .child(
            Icon::new(icon)
                .size(px(13.0))
                .text_color(if enabled {
                    colors::c(0x137A3F)
                } else {
                    colors::c(colors::TEXT_MUTED)
                }),
        )
        .child(
            div()
                .text_xs()
                .text_color(if enabled {
                    colors::c(0x137A3F)
                } else {
                    colors::c(colors::TEXT_SECONDARY)
                })
                .child(label),
        )
}
