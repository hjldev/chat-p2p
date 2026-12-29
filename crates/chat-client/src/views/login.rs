use crate::app_state::AuthMode;
use crate::theme::colors;
use crate::views::root::ChatApp;
use gpui_kit::component::button::{Button, ButtonCustomVariant, ButtonVariants as _};
use gpui_kit::component::input::Input;
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use std::sync::{Arc, OnceLock};

fn brand_icon() -> Arc<Image> {
    static ICON: OnceLock<Arc<Image>> = OnceLock::new();
    ICON.get_or_init(|| {
        Arc::new(Image::from_bytes(
            ImageFormat::Png,
            include_bytes!("../../assets/icon.png").to_vec(),
        ))
    })
    .clone()
}

pub fn render_login(
    app: &mut ChatApp,
    _window: &mut Window,
    cx: &mut Context<ChatApp>,
) -> impl IntoElement {
    let is_register = app.state.auth_mode == AuthMode::Register;
    let busy = app.state.auth_busy;
    let auto_login = app.state.auto_login;
    let auto_logging_in = app.state.auto_logging_in;
    let recent_servers = app.state.recent_servers.clone();

    let wechat_btn_style = ButtonCustomVariant::new(cx)
        .color(colors::c(colors::WECHAT_GREEN).into())
        .foreground(rgb(0xFFFFFF).into())
        .hover(colors::c(colors::WECHAT_GREEN_HOVER).into())
        .active(colors::c(0x05964B).into());

    div()
        .flex()
        .flex_col()
        .size_full()
        .items_center()
        .justify_center()
        .bg(colors::c(0xECEEF1))
        .child(
            div()
                .flex()
                .flex_col()
                .w(px(400.0))
                .p_8()
                .rounded(px(12.0))
                .bg(rgb(0xFFFFFF))
                .border_1()
                .border_color(colors::c(0xE2E5EA))
                .shadow_lg()
                .gap_4()
                // Brand header
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .items_center()
                        .gap_2()
                        .mb_2()
                        .child(
                            img(ImageSource::Image(brand_icon()))
                                .w(px(64.0))
                                .h(px(64.0))
                                .object_fit(ObjectFit::Contain),
                        )
                        .child(
                            div()
                                .text_xl()
                                .font_weight(FontWeight::BOLD)
                                .text_color(colors::c(colors::TEXT_PRIMARY))
                                .child("微连 ChatP2P"),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(colors::c(colors::TEXT_SECONDARY))
                                .child("普通消息走加密 TCP 服务器 · 大文件自动 P2P 打洞直连"),
                        ),
                )
                // Mode switch tabs (登录 / 注册)
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .p_1()
                        .rounded(px(8.0))
                        .bg(colors::c(0xF2F3F5))
                        .gap_1()
                        .child(mode_tab(
                            "tab-login",
                            "账号登录",
                            !is_register,
                            cx.listener(|this, _, _, cx| {
                                this.state.auth_mode = AuthMode::Login;
                                this.state.auth_error = None;
                                cx.notify();
                            }),
                        ))
                        .child(mode_tab(
                            "tab-register",
                            "注册新账号",
                            is_register,
                            cx.listener(|this, _, _, cx| {
                                this.state.auth_mode = AuthMode::Register;
                                this.state.auth_error = None;
                                cx.notify();
                            }),
                        )),
                )
                // Form fields
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap_1()
                        .child(field_group(
                            "服务器地址（自动保存）",
                            Input::new(&app.server_input).cleanable(true),
                        ))
                        .when(recent_servers.len() > 1, |el| {
                            el.child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .flex_wrap()
                                    .items_center()
                                    .gap_1()
                                    .pt(px(2.0))
                                    .child(
                                        div()
                                            .text_size(px(10.0))
                                            .text_color(colors::c(colors::TEXT_MUTED))
                                            .child("常用："),
                                    )
                                    .children(recent_servers.into_iter().take(4).enumerate().map(
                                        |(idx, addr)| {
                                            let pick = addr.clone();
                                            div()
                                                .id(ElementId::Name(
                                                    format!("login-srv-{idx}").into(),
                                                ))
                                                .cursor_pointer()
                                                .px(px(6.0))
                                                .py(px(2.0))
                                                .rounded(px(4.0))
                                                .bg(colors::c(0xF2F3F5))
                                                .hover(|s| {
                                                    s.bg(colors::c(colors::WECHAT_GREEN_SOFT))
                                                        .text_color(colors::c(0x137A3F))
                                                })
                                                .text_size(px(10.0))
                                                .text_color(colors::c(colors::TEXT_SECONDARY))
                                                .on_click(cx.listener(move |this, _, window, cx| {
                                                    this.select_login_recent_server(
                                                        pick.clone(),
                                                        window,
                                                        cx,
                                                    );
                                                }))
                                                .child(addr)
                                        },
                                    )),
                            )
                        }),
                )
                .child(field_group("微信号 / 用户名", Input::new(&app.username_input)))
                .when(is_register, |el| {
                    el.child(field_group("昵称", Input::new(&app.nickname_input)))
                })
                .child(field_group("密码", Input::new(&app.password_input)))
                .when(is_register, |el| {
                    el.child(field_group(
                        "邀请码（若服务器要求）",
                        Input::new(&app.invite_code_input),
                    ))
                })
                // Auto-login toggle row
                .child(
                    div()
                        .id("login-auto-login-toggle")
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .cursor_pointer()
                        .py(px(2.0))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.toggle_auto_login(cx);
                        }))
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_2()
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .w(px(15.0))
                                        .h(px(15.0))
                                        .rounded(px(4.0))
                                        .border_1()
                                        .bg(if auto_login {
                                            colors::c(colors::WECHAT_GREEN)
                                        } else {
                                            rgb(0xFFFFFF)
                                        })
                                        .border_color(if auto_login {
                                            colors::c(colors::WECHAT_GREEN)
                                        } else {
                                            colors::c(0xC6CBD2)
                                        })
                                        .text_size(px(10.0))
                                        .font_weight(FontWeight::BOLD)
                                        .text_color(rgb(0xFFFFFF))
                                        .child(if auto_login { "✓" } else { "" }),
                                )
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(colors::c(colors::TEXT_PRIMARY))
                                        .child("下次启动自动登录"),
                                ),
                        )
                        .child(
                            div()
                                .text_size(px(10.0))
                                .text_color(colors::c(colors::TEXT_MUTED))
                                .child("本地加密保存"),
                        ),
                )
                // Error box
                .when_some(app.state.auth_error.clone(), |el, err| {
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
                // Primary action button
                .child(
                    Button::new("auth-submit")
                        .custom(wechat_btn_style)
                        .w_full()
                        .loading(busy)
                        .label(if auto_logging_in {
                            "正在自动登录..."
                        } else if is_register {
                            "注册并登录"
                        } else {
                            "登录"
                        })
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.submit_auth(window, cx);
                        })),
                )
                // Quick cancel button while auto-logging in so user can switch account anytime
                .when(auto_logging_in, |el| {
                    el.child(
                        div()
                            .flex()
                            .justify_center()
                            .child(
                                div()
                                    .id("cancel-auto-login-btn")
                                    .cursor_pointer()
                                    .text_xs()
                                    .text_color(colors::c(colors::INFO_BLUE))
                                    .hover(|s| s.text_color(colors::c(colors::TEXT_PRIMARY)))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.cancel_auto_login(cx);
                                    }))
                                    .child("取消自动登录，切换其他账号"),
                            ),
                    )
                })
                // Local UDP info footer
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_center()
                        .pt_1()
                        .text_xs()
                        .text_color(colors::c(colors::TEXT_MUTED))
                        .child(match app.state.local_udp_addr {
                            Some(addr) => format!("本地 P2P QUIC/UDP 端口已就绪: :{}", addr.port()),
                            None => "正在初始化本地 P2P 引擎...".to_string(),
                        }),
                ),
        )
}

fn mode_tab(
    id: &'static str,
    label: &'static str,
    active: bool,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    div()
        .id(id)
        .flex_1()
        .flex()
        .items_center()
        .justify_center()
        .py(px(6.0))
        .rounded(px(6.0))
        .cursor_pointer()
        .text_sm()
        .font_weight(if active {
            FontWeight::SEMIBOLD
        } else {
            FontWeight::NORMAL
        })
        .bg(if active {
            rgb(0xFFFFFF)
        } else {
            colors::c(0xF2F3F5)
        })
        .text_color(if active {
            colors::c(colors::WECHAT_GREEN)
        } else {
            colors::c(colors::TEXT_SECONDARY)
        })
        .on_click(on_click)
        .child(label)
}

fn field_group(label: &'static str, input: impl IntoElement) -> impl IntoElement {
    div()
        .flex()
        .flex_col()
        .gap_1()
        .child(
            div()
                .text_xs()
                .font_weight(FontWeight::MEDIUM)
                .text_color(colors::c(colors::TEXT_SECONDARY))
                .child(label),
        )
        .child(input)
}
