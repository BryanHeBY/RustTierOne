//! Render desktop login startup, appearance, service settings and migration.

use std::{fs, io, path::PathBuf};

use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::switch::Switch;
use gpui_kit::component::{ActiveTheme, Disableable, Sizable};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;

use super::super::{Desktop, appearance::Appearance};
use super::{DesktopView, Page};
use crate::management::{Action, ResponderSetting};
use crate::platform::autostart::{self, Status};

impl DesktopView {
    pub(super) fn settings(&self, cx: &Context<Self>) -> Div {
        let theme = cx.theme();
        let active = cx.global::<Desktop>().appearance;
        let themes = [
            (
                "theme-system",
                self.local("System", "跟随系统"),
                Appearance::System,
            ),
            (
                "theme-light",
                self.local("Light", "浅色"),
                Appearance::Light,
            ),
            ("theme-dark", self.local("Dark", "深色"), Appearance::Dark),
        ];
        let appearance = div()
            .flex()
            .items_center()
            .justify_between()
            .flex_wrap()
            .gap_2()
            .child(self.local("Theme", "主题"))
            .child(div().flex().gap_1().children(themes.into_iter().map(
                |(id, label, appearance)| {
                    Button::new(id)
                        .small()
                        .label(label)
                        .when(active == appearance, |button| button.primary())
                        .when(active != appearance, |button| button.outline())
                        .on_click(cx.listener(move |view, _, window, cx| {
                            view.feedback = appearance.save().err().map(|error| error.to_string());
                            cx.global_mut::<Desktop>().appearance = appearance;
                            appearance.apply(window, cx);
                            cx.notify();
                        }))
                },
            )));
        div()
            .flex()
            .flex_col()
            .gap_4()
            .child(
                div()
                    .text_lg()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(self.local("Settings", "设置")),
            )
            .when(self.show_import_offer(), |settings| {
                settings.child(self.import_offer_panel(cx))
            })
            .child(self.section(self.local("Appearance", "外观"), appearance, cx))
            .child(self.section(
                self.local("Desktop app", "桌面应用"),
                self.desktop_startup_control(cx),
                cx,
            ))
            .child(self.section(
                self.local("System service", "系统服务"),
                self.startup_control(cx),
                cx,
            ))
            .child(self.section(
                self.local("Speed test", "测速"),
                self.speed_test_responder_control(cx),
                cx,
            ))
            .when_some(
                self.snapshot()
                    .and_then(|snapshot| snapshot.peer_names.as_ref()),
                |page, names| {
                    page.child(self.section(
                        self.local("Node display name", "节点显示名称"),
                        self.display_name_settings(names, cx),
                        cx,
                    ))
                },
            )
            .child(self.section(
                self.local("Desktop access", "桌面访问权限"),
                self.access_settings(cx),
                cx,
            ))
            .child(
                div().flex().child(
                    Button::new("moon-settings-link")
                        .small()
                        .link()
                        .label(self.local("Manage Moons in Peers", "在对端页管理 Moon"))
                        .on_click(cx.listener(|view, _, _, cx| view.select_page(Page::Peers, cx))),
                ),
            )
            .child(
                div()
                    .border_t_1()
                    .border_color(theme.border)
                    .pt_3()
                    .child(self.section(
                        self.local("Migration", "迁移"),
                        self.migration_section(cx),
                        cx,
                    )),
            )
    }

    fn speed_test_responder_control(&self, cx: &Context<Self>) -> Div {
        let state = self
            .snapshot()
            .and_then(|snapshot| snapshot.speed_test_responder);
        let label = self.local("Respond to speed tests", "响应对端测速");
        let row = div()
            .flex()
            .items_center()
            .justify_between()
            .gap_2()
            .child(div().text_sm().child(label));
        let row = match state {
            Some(ResponderSetting::Available(enabled)) => row.child(
                Switch::new("speed-test-responder")
                    .small()
                    .checked(enabled)
                    .on_change(cx.listener(move |view, requested: &bool, _, cx| {
                        if view.snapshot().is_some_and(|snapshot| {
                            snapshot.speed_test_responder
                                == Some(ResponderSetting::Available(!*requested))
                        }) {
                            view.send(Action::SetSpeedTestResponder(*requested), cx);
                        }
                    })),
            ),
            _ => {
                let hint = match state {
                    Some(ResponderSetting::Unsupported) => self.local(
                        "Update the local service to change this setting.",
                        "升级本机服务后可修改此设置。",
                    ),
                    Some(ResponderSetting::Unavailable) => self.local(
                        "Could not read the setting from the service.",
                        "无法从服务读取此设置。",
                    ),
                    _ => self.local("Waiting for the service…", "正在等待服务…"),
                };
                row.child(
                    div()
                        .text_xs()
                        .text_color(cx.theme().muted_foreground)
                        .child(hint),
                )
            }
        };
        div().flex().flex_col().gap_2().child(row).child(
            div().text_xs().text_color(cx.theme().muted_foreground).child(self.local(
                "Allow authorized peers on a shared network to measure this device. Turning this off does not prevent you from starting a test.",
                "允许同一网络中已获授权的对端对本机测速。关闭后，你仍可主动发起测速。",
            )),
        )
    }

    pub(super) fn refresh_desktop_startup(&mut self) {
        self.desktop_startup = autostart::status().map_err(|error| error.to_string());
    }

    fn desktop_startup_control(&self, cx: &Context<Self>) -> Div {
        let enabled = match &self.desktop_startup {
            Ok(Status::On) => true,
            #[cfg(target_os = "macos")]
            Ok(Status::ApprovalRequired) => true,
            _ => false,
        };
        let label = self.local("Start desktop app at sign-in", "登录后启动桌面 App");
        let mut controls = div().flex().flex_col().gap_2().child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap_2()
                .child(div().text_sm().child(label))
                .child(
                    Switch::new("desktop-startup")
                        .small()
                        .checked(enabled)
                        .disabled(self.desktop_startup.is_err())
                        .on_change(cx.listener(|view, enabled, _, cx| {
                            view.feedback = autostart::set(*enabled)
                                .err()
                                .map(|error| error.to_string());
                            view.refresh_desktop_startup();
                            cx.notify();
                        })),
                ),
        );
        #[cfg(target_os = "macos")]
        if self.desktop_startup == Ok(Status::ApprovalRequired) {
            controls = controls.child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(self.local("Waiting for approval in System Settings", "等待系统批准"))
                    .child(
                        Button::new("open-login-items")
                            .small()
                            .link()
                            .label(self.local("Open Login Items", "打开登录项"))
                            .on_click(|_, _, _| autostart::open_settings()),
                    ),
            );
        }
        if let Err(error) = &self.desktop_startup {
            controls = controls.child(div().text_sm().child(error.clone()));
        }
        controls
    }

    pub(super) fn login_offer_panel(&self, cx: &Context<Self>) -> Div {
        self.section(
            self.local("Login startup", "登录自启"),
            div()
                .flex()
                .flex_col()
                .gap_2()
                .child(self.local(
                    "Open the RustTierOne tray automatically when you sign in?",
                    "要在登录时自动打开 RustTierOne 托盘吗？",
                ))
                .child(
                    div()
                        .flex()
                        .gap_2()
                        .child(
                            Button::new("enable-login-offer")
                                .primary()
                                .label(self.local("Start at sign-in", "登录后启动"))
                                .on_click(cx.listener(|view, _, _, cx| {
                                    view.select_page(Page::Settings, cx);
                                    match autostart::set(true) {
                                        Ok(()) => view.finish_login_offer(),
                                        Err(error) => view.feedback = Some(error.to_string()),
                                    }
                                    view.refresh_desktop_startup();
                                    cx.notify();
                                })),
                        )
                        .child(
                            Button::new("dismiss-login-offer")
                                .ghost()
                                .label(self.local("Skip", "跳过"))
                                .on_click(cx.listener(|view, _, _, cx| {
                                    view.finish_login_offer();
                                    cx.notify();
                                })),
                        ),
                ),
            cx,
        )
    }

    fn finish_login_offer(&mut self) {
        self.login_offer = false;
        if let Err(error) = save_login_choice() {
            self.feedback = Some(error.to_string());
        }
    }

    fn section(&self, title: &'static str, content: impl IntoElement, cx: &Context<Self>) -> Div {
        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(div().font_weight(FontWeight::SEMIBOLD).child(title))
            .child(
                div()
                    .p_3()
                    .rounded_md()
                    .border_1()
                    .border_color(cx.theme().border)
                    .child(content),
            )
    }
}

fn login_choice() -> Option<PathBuf> {
    Some(
        dirs::config_dir()?
            .join("RustTierOne")
            .join("desktop-login-configured"),
    )
}

pub(super) fn login_offer_available() -> bool {
    login_choice().is_some_and(|path| !path.exists())
}

fn save_login_choice() -> io::Result<()> {
    let file = login_choice()
        .ok_or_else(|| io::Error::other("user configuration directory is unavailable"))?;
    fs::create_dir_all(file.parent().expect("the marker has a parent directory"))?;
    fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(file)?;
    Ok(())
}
