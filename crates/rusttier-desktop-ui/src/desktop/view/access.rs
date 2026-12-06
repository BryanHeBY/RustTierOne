//! Explain connection failures in terms of the current platform's authorization model.

use gpui_kit::component::ActiveTheme;
#[cfg(any(target_os = "linux", windows))]
use gpui_kit::component::button::{Button, ButtonVariants};
#[cfg(any(target_os = "linux", windows))]
use gpui_kit::component::{Disableable, Sizable};
#[cfg(any(target_os = "linux", windows))]
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;
use rusttier_management_client::service::{StartupPolicy, Status};

use super::DesktopView;
#[cfg(target_os = "linux")]
use crate::management::Action;
use crate::management::ConnectionFailure;
#[cfg(target_os = "linux")]
use crate::platform::linux_access::Access;

impl DesktopView {
    pub(super) fn failure_title(&self, failure: &ConnectionFailure) -> &'static str {
        match failure {
            ConnectionFailure::Service(state) => self.service_label(Some(*state)),
            #[cfg(target_os = "linux")]
            ConnectionFailure::LinuxAccess(Access::NeedsNewSession) => {
                self.local("Sign in again to activate access", "重新登录以启用权限")
            }
            #[cfg(target_os = "linux")]
            ConnectionFailure::LinuxAccess(_) => {
                self.local("Desktop access required", "需要桌面访问权限")
            }
            #[cfg(target_os = "macos")]
            ConnectionFailure::MacAccess => self.local("Desktop access denied", "桌面访问被拒绝"),
            #[cfg(windows)]
            ConnectionFailure::WindowsAccess => {
                self.local("Desktop access required", "需要桌面访问权限")
            }
            _ => self.strings.service_unavailable,
        }
    }

    pub(super) fn connection_panel(&self, cx: &Context<Self>) -> Option<Div> {
        let failure = self.data.result.as_ref()?.as_ref().err()?;
        Some(self.connection_panel_for(failure, cx))
    }

    pub(super) fn access_issue(&self) -> bool {
        match self
            .data
            .result
            .as_ref()
            .and_then(|result| result.as_ref().err())
        {
            #[cfg(target_os = "linux")]
            Some(ConnectionFailure::LinuxAccess(_)) => true,
            #[cfg(target_os = "macos")]
            Some(ConnectionFailure::MacAccess) => true,
            #[cfg(windows)]
            Some(ConnectionFailure::WindowsAccess) => true,
            _ => false,
        }
    }

    pub(super) fn access_settings(&self, cx: &Context<Self>) -> Div {
        if self.access_issue()
            && let Some(panel) = self.connection_panel(cx)
        {
            return panel;
        }
        #[cfg(target_os = "linux")]
        if self.snapshot().is_none()
            && let Some(access) = self.data.pending_group
        {
            return self.connection_panel_for(&ConnectionFailure::LinuxAccess(access), cx);
        }
        div().text_sm().child(if self.snapshot().is_some() {
            self.local("Desktop access is available", "桌面访问权限可用")
        } else {
            self.local(
                "Access is checked when the service is available",
                "服务运行后会检查访问权限",
            )
        })
    }

    fn connection_panel_for(&self, failure: &ConnectionFailure, cx: &Context<Self>) -> Div {
        let theme = cx.theme();
        let detail = match failure {
            ConnectionFailure::Custom(detail) => detail,
            ConnectionFailure::Service(Status::NotInstalled) => self.local(
                "Install the RustTierOne system service to manage this device.",
                "请安装 RustTierOne 系统服务以管理此设备。",
            ),
            ConnectionFailure::Service(Status::Stopped | Status::Failed)
                if self.data.startup == Some(StartupPolicy::Disabled) => self.local(
                    "The operating system disabled this service. Ask an administrator to enable manual startup.",
                    "系统已禁用此服务，请管理员恢复手动启动权限。",
                ),
            ConnectionFailure::Service(Status::Stopped | Status::Failed) => self.local(
                "Use the service switch in Diagnostics to start RustTierOne.",
                "在「诊断」页使用服务开关启动 RustTierOne。",
            ),
            ConnectionFailure::Service(_) => self.local(
                "The management connection will refresh when the service is running.",
                "服务运行后将自动刷新管理连接。",
            ),
            ConnectionFailure::Unavailable => self.local(
                "The local management endpoint did not respond. Check the system service in Diagnostics.",
                "本机管理接口未响应。请在「诊断」页查看服务状态。",
            ),
            #[cfg(target_os = "linux")]
            ConnectionFailure::LinuxAccess(Access::NeedsGrant) => self.local(
                "Administrator approval lets this account manage all local RustTier networks.",
                "管理员确认后，当前账号可管理本机所有 RustTier 网络。",
            ),
            #[cfg(target_os = "linux")]
            ConnectionFailure::LinuxAccess(Access::NeedsNewSession) => self.sign_in_hint(),
            #[cfg(target_os = "linux")]
            ConnectionFailure::LinuxAccess(Access::Denied) => self.local(
                "Ask an administrator to check the local management socket permissions for the rusttier group.",
                "请管理员检查 rusttier 组访问本机管理 socket 的权限。",
            ),
            #[cfg(target_os = "macos")]
            ConnectionFailure::MacAccess => self.local(
                "The macOS management socket is restricted to administrators. Use an administrator account. If its membership just changed, sign out and back in.",
                "macOS 管理 socket 仅限管理员访问。请使用管理员账号。如果管理员组归属刚变更，请注销后重新登录。",
            ),
            #[cfg(windows)]
            ConnectionFailure::WindowsAccess => self.local(
                "Approve the Windows prompt with the same administrator account that runs this app.",
                "请使用运行此 App 的同一管理员账号确认 Windows 授权提示。",
            ),
        };
        let panel = div()
            .flex()
            .flex_col()
            .gap_1()
            .p_3()
            .rounded_md()
            .border_1()
            .border_color(theme.warning.opacity(0.55))
            .bg(theme.warning.opacity(0.09))
            .text_sm()
            .child(
                div()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(self.failure_title(failure)),
            )
            .child(div().child(detail.to_owned()));
        #[cfg(target_os = "linux")]
        let panel = panel
            .when(matches!(failure, ConnectionFailure::LinuxAccess(Access::NeedsGrant))
                && self.data.grant != Some(Ok(())), |panel| {
                panel.child(div().mt_1().child(
                    Button::new("authorize").primary().small()
                        .label(self.local("Authorize desktop access", "授权桌面访问"))
                        .disabled(self.data.administrator_busy)
                        .on_click(cx.listener(|view, _, _, cx| view.send(Action::GrantDesktopAccess, cx))),
                ))
            })
            .when_some(self.data.grant, |panel, result| {
                let note = match result {
                    Ok(()) if matches!(failure, ConnectionFailure::LinuxAccess(Access::NeedsNewSession)) => return panel,
                    Ok(()) => self.sign_in_hint(),
                    Err(std::io::ErrorKind::Interrupted) => self.local("Authorization canceled.", "授权已取消。"),
                    Err(_) => self.local(
                        "Authorization failed. Ask an administrator to add your account to the rusttier group, then sign out and back in.",
                        "授权失败。请管理员将当前账号添加到 rusttier 组，然后注销并重新登录。",
                    ),
                };
                panel.child(div().mt_1().child(note))
            });
        #[cfg(windows)]
        let panel = panel.when(
            matches!(failure, ConnectionFailure::WindowsAccess),
            |panel| {
                panel.child(
                    div().mt_1().child(
                        Button::new("authorize")
                            .primary()
                            .small()
                            .label(self.strings.authorize)
                            .disabled(self.data.administrator_busy)
                            .on_click(cx.listener(|view, _, _, cx| {
                                view.feedback =
                                    crate::platform::authorize(&view.state_dir, view.language)
                                        .err()
                                        .map(|error| error.to_string());
                                cx.notify();
                            })),
                    ),
                )
            },
        );
        panel
    }

    #[cfg(target_os = "linux")]
    fn sign_in_hint(&self) -> &'static str {
        self.local(
            "Sign out of the desktop session and back in so the tray receives the updated group membership.",
            "请注销桌面会话并重新登录，让托盘进程获得更新后的组权限。",
        )
    }
}
