//! Show daemon and overlay health and export a report without login credentials.

use gpui_kit::base::Disableable;
use gpui_kit::component::button::{Button, ButtonCustomVariant, ButtonVariants};
use gpui_kit::component::input::Input;
use gpui_kit::component::switch::Switch;
use gpui_kit::component::{ActiveTheme, Icon, Sizable};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;
use rusttier_management_client::probe::{ProbeOutcome, ProbeTarget};
use rusttier_management_client::service::{Operation, StartupPolicy, Status};

use super::{DesktopView, Page, speed_test::compact_choice, status_badge};
use crate::management::Action;

impl DesktopView {
    pub(super) fn diagnostics(&self, cx: &Context<Self>) -> Div {
        let theme = cx.theme();
        div()
            .flex()
            .flex_col()
            .gap_3()
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(
                        div()
                            .text_lg()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(self.local("Local diagnostics", "本机诊断")),
                    )
                    .child(
                        Button::new("refresh-status")
                            .small()
                            .outline()
                            .label(self.strings.refresh)
                            .on_click(cx.listener(|view, _, _, cx| view.send(Action::Refresh, cx))),
                    ),
            )
            .child(self.service_controls(cx))
            .when_some(self.snapshot(), |page, snapshot| {
                page.child(
                    div()
                        .flex()
                        .flex_wrap()
                        .gap_3()
                        .child(self.metric(
                            self.local("Node ID", "节点 ID"),
                            snapshot.status.address.clone(),
                            cx,
                        ))
                        .child(self.metric(
                            self.local("Overlay status", "组网状态"),
                            status_badge(
                                self.strings.online_state(snapshot.status.online),
                                if snapshot.status.online {
                                    theme.success
                                } else {
                                    theme.muted_foreground
                                },
                                theme.foreground,
                            ),
                            cx,
                        ))
                        .child(self.metric(
                            self.local("TCP fallback", "TCP 回退"),
                            if snapshot.status.tcp_fallback_active {
                                self.local("Active", "已启用")
                            } else {
                                self.local("Inactive", "未启用")
                            },
                            cx,
                        ))
                        .child(self.metric(
                            self.local("Joined networks", "已加入网络"),
                            snapshot.networks.len().to_string(),
                            cx,
                        )),
                )
            })
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap_2()
                    .child(
                        Button::new("copy-report")
                            .small()
                            .outline()
                            .label(self.local("Copy diagnostics", "复制诊断摘要"))
                            .disabled(self.snapshot().is_none())
                            .on_click(cx.listener(|view, _, _, cx| {
                                if let Some(snapshot) = view.snapshot() {
                                    cx.write_to_clipboard(ClipboardItem::new_string(
                                        snapshot.report(),
                                    ));
                                }
                            })),
                    )
                    .child(
                        Button::new("save-report")
                            .small()
                            .outline()
                            .label(self.local("Save diagnostics", "保存诊断报告"))
                            .disabled(self.snapshot().is_none())
                            .on_click(cx.listener(|view, _, _, cx| view.save_report(cx))),
                    ),
            )
            .child(self.probe_controls(cx))
    }

    pub(super) fn migration_section(&self, cx: &Context<Self>) -> Div {
        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(self.migration_controls(cx))
            .child(
                div().flex().child(
                    Button::new("choose-import-source")
                        .small()
                        .outline()
                        .label(self.local(
                            "Choose ZeroTier state directory…",
                            "选择 ZeroTier 状态目录…",
                        ))
                        .on_click(cx.listener(|view, _, _, cx| view.choose_import_source(cx))),
                ),
            )
    }

    pub(super) fn service_label(&self, status: Option<Status>) -> &'static str {
        match status {
            Some(Status::Running) => self.local("Running", "运行中"),
            Some(Status::Stopped) => self.local("Stopped", "已停止"),
            Some(Status::Starting) => self.local("Starting", "正在启动"),
            Some(Status::Stopping) => self.local("Stopping", "正在停止"),
            Some(Status::Failed) => self.local("Service failed", "服务故障"),
            Some(Status::NotInstalled) => self.local("Service not installed", "服务未安装"),
            Some(Status::Paused) => self.local("Paused", "已暂停"),
            _ => self.local("Unknown", "未知"),
        }
    }

    fn service_controls(&self, cx: &Context<Self>) -> Div {
        let theme = cx.theme();
        let status = self.data.service;
        let active = matches!(status, Some(Status::Running | Status::Paused));
        let startable = matches!(status, Some(Status::Stopped | Status::Failed))
            && self.data.startup != Some(StartupPolicy::Disabled);
        let color = match status {
            Some(Status::Running) => theme.success,
            Some(Status::Starting | Status::Stopping | Status::Paused) => theme.warning,
            Some(Status::Failed) => theme.danger,
            _ => theme.muted_foreground,
        };
        let busy = self.data.administrator_busy;
        div()
            .flex()
            .flex_col()
            .gap_2()
            .p_3()
            .rounded_md()
            .bg(theme.muted.opacity(0.3))
            .border_1()
            .border_color(theme.border)
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .flex_wrap()
                    .gap_2()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child(self.local("System service", "本地服务")),
                            )
                            .child(status_badge(
                                self.service_label(status),
                                color,
                                theme.foreground,
                            )),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .flex_wrap()
                            .gap_2()
                            .child(
                                Switch::new("service-running")
                                    .small()
                                    .color(theme.success)
                                    .label(self.local("Run service now", "当前运行服务"))
                                    .checked(active)
                                    .disabled(busy || !(active || startable))
                                    .on_change(cx.listener(|view, enabled, _, cx| {
                                        view.send(
                                            Action::Service(if *enabled {
                                                Operation::Start
                                            } else {
                                                Operation::Stop
                                            }),
                                            cx,
                                        );
                                    })),
                            )
                            .child(self.restart_control(active, cx)),
                    ),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .text_sm()
                    .child(self.local("Start at boot", "开机启动"))
                    .child(self.startup_status())
                    .child(
                        Button::new("manage-startup")
                            .small()
                            .link()
                            .label(self.local("Manage in Settings", "前往设置"))
                            .on_click(
                                cx.listener(|view, _, _, cx| view.select_page(Page::Settings, cx)),
                            ),
                    ),
            )
    }

    fn restart_control(&self, active: bool, cx: &Context<Self>) -> Button {
        let accent: Hsla = if cx.theme().is_dark() {
            rgb(0xff9f89).into()
        } else {
            rgb(0xa43d29).into()
        };
        let restart_style = ButtonCustomVariant::new(cx)
            .color(accent)
            .foreground(accent)
            .hover(accent.opacity(0.18))
            .active(accent.opacity(0.24));
        let restarting = self.data.service_operation == Some(Operation::Restart);
        Button::new("restart-service")
            .small()
            .custom(restart_style)
            .outline()
            .icon(Icon::default().path("icons/rotate-cw.svg"))
            .label(if restarting {
                self.local("Restarting…", "重启中…")
            } else {
                self.local("Restart service", "重启服务")
            })
            .disabled(
                self.data.administrator_busy
                    || !active
                    || self.data.startup == Some(StartupPolicy::Disabled),
            )
            .on_click(
                cx.listener(|view, _, _, cx| view.send(Action::Service(Operation::Restart), cx)),
            )
    }

    fn startup_status(&self) -> &'static str {
        match self.data.startup {
            Some(StartupPolicy::Automatic) => self.local("Enabled", "已开启"),
            Some(StartupPolicy::Manual) => self.local("Disabled", "已关闭"),
            Some(StartupPolicy::Disabled) => self.local("Disabled by the system", "已被系统禁用"),
            Some(StartupPolicy::NotInstalled) => self.local("Not installed", "未安装"),
            _ => self.local("Unknown", "未知"),
        }
    }

    pub(super) fn startup_control(&self, cx: &Context<Self>) -> Div {
        let policy = self.data.startup;
        let label = self.local("Start at boot", "开机启动");
        let mut row = div()
            .flex()
            .items_center()
            .justify_between()
            .gap_2()
            .text_sm()
            .child(label);
        if matches!(
            policy,
            Some(StartupPolicy::Automatic | StartupPolicy::Manual)
        ) {
            row = row.child(
                Switch::new("service-startup")
                    .small()
                    .label(self.startup_status())
                    .disabled(self.data.administrator_busy)
                    .checked(policy == Some(StartupPolicy::Automatic))
                    .on_change(cx.listener(|view, enabled, _, cx| {
                        view.send(
                            Action::Service(if *enabled {
                                Operation::Enable
                            } else {
                                Operation::Disable
                            }),
                            cx,
                        );
                    })),
            );
        } else {
            row = row.child(self.startup_status());
        }
        row
    }

    fn metric(&self, label: &'static str, value: impl IntoElement, cx: &Context<Self>) -> Div {
        div()
            .min_w(px(116.))
            .flex()
            .flex_col()
            .items_start()
            .gap_1()
            .px_2()
            .child(
                div()
                    .text_size(px(13.))
                    .text_color(cx.theme().muted_foreground)
                    .child(label),
            )
            .child(
                div()
                    .text_size(px(15.))
                    .font_weight(FontWeight::MEDIUM)
                    .child(value),
            )
    }

    fn save_report(&self, cx: &mut Context<Self>) {
        let Some(report) = self.snapshot().map(|snapshot| snapshot.report()) else {
            return;
        };
        self.save_diagnostic_json(report, "rusttier-diagnostics.json", cx);
    }

    pub(super) fn save_diagnostic_json(
        &self,
        report: String,
        filename: &str,
        cx: &mut Context<Self>,
    ) {
        let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
            .map(std::path::PathBuf::from)
            .unwrap_or_default();
        let choice = cx.prompt_for_new_path(&home, Some(filename));
        let executor = cx.background_executor().clone();
        cx.spawn(async move |view, cx| {
            let Ok(Ok(Some(path))) = choice.await else {
                return;
            };
            let result = executor
                .spawn(async move { std::fs::write(path, report) })
                .await;
            let _ = view.update(cx, |view, cx| {
                view.feedback = Some(match result {
                    Ok(()) => view
                        .local("Diagnostic report saved", "诊断报告已保存")
                        .to_owned(),
                    Err(error) => error.to_string(),
                });
                cx.notify();
            });
        })
        .detach();
    }

    fn probe_controls(&self, cx: &Context<Self>) -> Div {
        let networks = self
            .snapshot()
            .map_or(&[][..], |snapshot| snapshot.networks.as_slice());
        let selected = self
            .selected_network
            .as_deref()
            .filter(|id| networks.iter().any(|network| network.id == *id))
            .or_else(|| networks.first().map(|network| network.id.as_str()));
        let enabled = selected.is_some();
        let target_network = selected.map(str::to_owned);
        div()
            .flex()
            .flex_col()
            .gap_3()
            .border_t_1()
            .border_color(cx.theme().border)
            .pt_4()
            .child(
                div()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(self.local("Connectivity test", "连通性测试")),
            )
            .when(!enabled, |pane| {
                pane.child(self.local(
                    "Join a network to test its connectivity.",
                    "加入网络后可测试连通性。",
                ))
            })
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap_2()
                    .children(networks.iter().map(|network| {
                        let id = network.id.clone();
                        let button = compact_choice(
                            Button::new(SharedString::from(format!("probe-{id}"))),
                            selected == Some(id.as_str()),
                            cx,
                        )
                        .label(if network.name.is_empty() {
                            id.clone()
                        } else {
                            format!("{} · {id}", network.name)
                        });
                        button.on_click(cx.listener(move |view, _, _, cx| {
                            view.selected_network = Some(id.clone());
                            cx.notify();
                        }))
                    })),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(Input::new(&self.probe_address).small()),
                    )
                    .child(
                        div()
                            .w(px(144.))
                            .child(Input::new(&self.probe_port).small()),
                    )
                    .child(
                        Button::new("probe-start")
                            .small()
                            .outline()
                            .label(self.local("Test", "测试"))
                            .disabled(!enabled)
                            .on_click(cx.listener(move |view, _, _, cx| {
                                let Some(network) = &target_network else {
                                    return;
                                };
                                let address = view.probe_address.read(cx).value();
                                let port = view.probe_port.read(cx).value();
                                let parsed_address = address.trim().parse();
                                let parsed_port = if port.trim().is_empty() {
                                    Ok(None)
                                } else {
                                    port.trim().parse().map(Some)
                                };
                                if let (Ok(address), Ok(port)) = (parsed_address, parsed_port) {
                                    view.send(
                                        Action::Probe(
                                            network.clone(),
                                            ProbeTarget { address, port },
                                        ),
                                        cx,
                                    );
                                } else {
                                    view.feedback = Some(
                                        view.local(
                                            "Enter an IP and, optionally, a valid TCP port.",
                                            "请输入 IP，可选填有效的 TCP 端口。",
                                        )
                                        .to_owned(),
                                    );
                                    cx.notify();
                                }
                            })),
                    ),
            )
            .when_some(self.data.probe.as_ref(), |pane, saved| {
                let message = match saved {
                    Ok(result) => {
                        let outcome = match result.outcome {
                            ProbeOutcome::Reachable => self.local("Reachable", "可达"),
                            ProbeOutcome::Refused => {
                                self.local("TCP connection refused", "TCP 连接被拒绝")
                            }
                            ProbeOutcome::TimedOut => self.local("Timed out", "超时"),
                            ProbeOutcome::Unavailable => {
                                self.local("Probe unavailable", "无法执行测试")
                            }
                        };
                        let endpoint = result.target.port.map_or_else(
                            || result.target.address.to_string(),
                            |port| {
                                std::net::SocketAddr::new(result.target.address, port.get())
                                    .to_string()
                            },
                        );
                        let mut info = format!("{endpoint} · {outcome}");
                        if let Some(elapsed) = result.elapsed_ms {
                            info.push_str(&format!(" · {elapsed:.1} ms"));
                        }
                        if let Some(detail) = &result.detail {
                            info.push_str(&format!(" · {detail}"));
                        }
                        info
                    }
                    Err(error) => error.clone(),
                };
                pane.child(div().text_sm().child(message))
            })
    }

    #[cfg(windows)]
    fn migration_controls(&self, cx: &Context<Self>) -> Button {
        Button::new("import-profile")
            .outline()
            .label(self.strings.import)
            .on_click(cx.listener(|view, _, _, cx| view.begin_import(cx)))
    }

    pub(super) fn begin_import(&mut self, cx: &mut Context<Self>) {
        self.dismiss_import_offer();
        #[cfg(windows)]
        {
            self.feedback = crate::platform::import(&self.state_dir, self.language, None)
                .err()
                .map(|error| error.to_string());
            cx.notify();
        }
        #[cfg(unix)]
        self.import(false, None, cx);
    }

    fn choose_import_source(&mut self, cx: &mut Context<Self>) {
        let choice = cx.prompt_for_paths(PathPromptOptions {
            files: false,
            directories: true,
            multiple: false,
            prompt: Some(
                self.local("Choose ZeroTier state directory", "选择 ZeroTier 状态目录")
                    .into(),
            ),
        });
        cx.spawn(async move |view, cx| {
            let Ok(Ok(Some(mut paths))) = choice.await else {
                return;
            };
            let Some(source) = paths.pop() else { return };
            let _ = view.update(cx, |view, cx| {
                #[cfg(windows)]
                {
                    view.feedback =
                        crate::platform::import(&view.state_dir, view.language, Some(&source))
                            .err()
                            .map(|error| error.to_string());
                    cx.notify();
                }
                #[cfg(unix)]
                view.import(false, Some(source), cx);
            });
        })
        .detach();
    }

    #[cfg(unix)]
    fn migration_controls(&self, cx: &Context<Self>) -> Div {
        let section = div().flex().flex_col().items_start().gap_3();
        let Some(report) = &self.migration else {
            return section.child(
                Button::new("import-profile")
                    .outline()
                    .label(self.strings.import)
                    .disabled(self.importing)
                    .on_click(cx.listener(|view, _, _, cx| view.begin_import(cx))),
            );
        };
        let target_running =
            self.snapshot().is_some() || self.data.service == Some(Status::Running);
        let replacing = report.replaces_identity();
        section
            .child(
                div()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(self.local("What will be imported", "将导入的内容")),
            )
            .child(property(
                self.strings.source_directory,
                report.source.display().to_string(),
            ))
            .child(property(
                self.strings.destination_directory,
                report.destination.display().to_string(),
            ))
            .child(property(self.strings.node_address, report.address.clone()))
            .child(property(self.strings.networks, report.networks.join(", ")))
            .child(property(self.strings.moons, report.moons.join(", ")))
            .child(property(
                self.strings.global_settings,
                report.settings.join(", "),
            ))
            .when(report.source_running, |section| {
                section.child(self.local(
                    "Stop ZeroTier before applying the import.",
                    "请先停止 ZeroTier，再应用导入。",
                ))
            })
            .when(target_running, |section| {
                section.child(self.local(
                    "Stop the RustTier service before applying the import.",
                    "请先停止 RustTier 服务，再应用导入。",
                ))
            })
            .when(replacing, |section| {
                section.child(self.strings.existing_identity)
            })
            .child(
                div()
                    .flex()
                    .gap_2()
                    .child(
                        Button::new("import-apply")
                            .outline()
                            .label(self.local("Start import", "开始导入"))
                            .disabled(report.source_running || target_running || self.importing)
                            .on_click(cx.listener(|view, _, _, cx| view.import(true, None, cx))),
                    )
                    .child(
                        Button::new("import-cancel")
                            .ghost()
                            .label(self.local("Cancel", "取消"))
                            .on_click(cx.listener(|view, _, _, cx| {
                                view.migration = None;
                                cx.notify();
                            })),
                    ),
            )
    }

    #[cfg(unix)]
    fn import(&mut self, apply: bool, source: Option<std::path::PathBuf>, cx: &mut Context<Self>) {
        use crate::platform::migration;

        if self.importing {
            return;
        }
        let previous = apply.then(|| self.migration.clone()).flatten();
        let state_dir = self.state_dir.clone();
        self.importing = true;
        cx.notify();
        let execution = cx.background_executor().spawn(async move {
            match previous {
                Some(preview) => migration::apply(&preview),
                None => migration::preview(&state_dir, source.as_deref()),
            }
        });
        cx.spawn(async move |view, cx| {
            let result = execution.await;
            let _ = view.update(cx, |view, cx| {
                view.importing = false;
                match result {
                    Ok(report) if report.applied => {
                        view.migration = None;
                        view.feedback = Some(report.backup.as_ref().map_or_else(
                            || view.strings.import_completed.to_owned(),
                            |backup| {
                                format!(
                                    "{} {}  {}",
                                    view.strings.import_completed,
                                    view.strings.backup,
                                    backup.display()
                                )
                            },
                        ));
                    }
                    Ok(preview) => {
                        view.feedback = None;
                        view.migration = Some(preview);
                    }
                    Err(error) => {
                        view.feedback = Some(format!("{} {error}", view.strings.import_failed))
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }
}

#[cfg(unix)]
fn property(label: &'static str, value: impl Into<SharedString>) -> Div {
    div()
        .flex()
        .gap_3()
        .text_sm()
        .child(div().w(px(128.)).child(label))
        .child(value.into())
}
