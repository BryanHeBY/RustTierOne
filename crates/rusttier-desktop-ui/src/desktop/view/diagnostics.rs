//! Show daemon and overlay health and export a report without login credentials.

use gpui_kit::base::Disableable;
use gpui_kit::component::ActiveTheme;
use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::input::Input;
use gpui_kit::component::switch::Switch;
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;
use rusttier_management_client::probe::{ProbeOutcome, ProbeTarget};
use rusttier_management_client::service::{Operation, StartupPolicy, Status};

use super::DesktopView;
use crate::management::Action;

impl DesktopView {
    pub(super) fn diagnostics(&self, cx: &Context<Self>) -> Div {
        let theme = cx.theme();
        let service = match self.data.service {
            Some(Status::Running) => self.local("Running", "运行中"),
            Some(Status::Stopped) => self.local("Stopped", "已停止"),
            Some(Status::Starting) => self.local("Starting", "正在启动"),
            Some(Status::Stopping) => self.local("Stopping", "正在停止"),
            Some(Status::Failed) => self.local("Failed", "启动失败"),
            Some(Status::NotInstalled) => self.local("Not installed", "未安装"),
            Some(Status::Paused) => self.local("Paused", "已暂停"),
            _ => self.local("Unknown", "未知"),
        };
        let failure = self
            .data
            .result
            .as_ref()
            .and_then(|result| result.as_ref().err())
            .cloned();
        div()
            .flex()
            .flex_col()
            .gap_4()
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
                            .outline()
                            .label(self.strings.refresh)
                            .on_click(cx.listener(|view, _, _, cx| view.send(Action::Refresh, cx))),
                    ),
            )
            .child(property(self.local("System service", "本地服务"), service))
            .child(self.startup_control(cx))
            .when_some(self.snapshot(), |page, snapshot| {
                page.child(property(
                    self.local("Node ID", "节点 ID"),
                    snapshot.status.address.clone(),
                ))
                .child(property(
                    self.local("Overlay status", "组网状态"),
                    self.strings.online_state(snapshot.status.online),
                ))
                .child(property(
                    self.local("TCP fallback", "TCP 回退"),
                    if snapshot.status.tcp_fallback_active {
                        self.local("Active", "已启用")
                    } else {
                        self.local("Inactive", "未启用")
                    },
                ))
                .child(property(
                    self.local("Joined networks", "已加入网络"),
                    snapshot.networks.len().to_string(),
                ))
            })
            .when_some(failure, |page, failure| {
                page.child(
                    div()
                        .text_sm()
                        .text_color(theme.muted_foreground)
                        .child(failure),
                )
            })
            .child({
                let status = self.data.service;
                let blocked = self.data.startup == Some(StartupPolicy::Disabled);
                let active = matches!(status, Some(Status::Running | Status::Paused));
                let stopped = matches!(status, Some(Status::Stopped | Status::Failed));
                div().flex().flex_wrap().gap_2().children(
                    [
                        (
                            !blocked && stopped,
                            Operation::Start,
                            "start-service",
                            self.local("Start service", "启动服务"),
                        ),
                        (
                            !blocked && active,
                            Operation::Restart,
                            "restart-service",
                            self.local("Restart service", "重启服务"),
                        ),
                        (
                            active,
                            Operation::Stop,
                            "stop-service",
                            self.local("Stop service", "停止服务"),
                        ),
                    ]
                    .into_iter()
                    .filter(|(show, ..)| *show)
                    .map(|(_, operation, id, label)| {
                        Button::new(id).outline().label(label).on_click(cx.listener(
                            move |view, _, _, cx| view.send(Action::Service(operation), cx),
                        ))
                    }),
                )
            })
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap_2()
                    .child(
                        Button::new("copy-report")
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
                            .outline()
                            .label(self.local("Save diagnostics", "保存诊断报告"))
                            .disabled(self.snapshot().is_none())
                            .on_click(cx.listener(|view, _, _, cx| view.save_report(cx))),
                    )
                    .children(authorization(self, cx)),
            )
            .child(self.probe_controls(cx))
            .child(self.migration_controls(cx))
            .child(
                Button::new("choose-import-source")
                    .outline()
                    .label(self.local(
                        "Choose ZeroTier state directory…",
                        "选择 ZeroTier 状态目录…",
                    ))
                    .on_click(cx.listener(|view, _, _, cx| view.choose_import_source(cx))),
            )
    }

    fn startup_control(&self, cx: &Context<Self>) -> Div {
        let policy = self.data.startup;
        let label = self.local("Start service at boot", "开机启动服务");
        if cfg!(any(target_os = "linux", windows))
            && matches!(
                policy,
                Some(StartupPolicy::Automatic | StartupPolicy::Manual)
            )
        {
            return div().child(
                Switch::new("service-startup")
                    .label(label)
                    .checked(policy == Some(StartupPolicy::Automatic))
                    .on_change(cx.listener(|view, enabled, _, cx| {
                        let operation = if *enabled {
                            Operation::Enable
                        } else {
                            Operation::Disable
                        };
                        view.send(Action::Service(operation), cx);
                    })),
            );
        }
        let status = match policy {
            Some(StartupPolicy::Automatic) => self.local("Automatic", "自动"),
            Some(StartupPolicy::Manual) => self.local("Manual", "手动"),
            Some(StartupPolicy::Disabled) => self.local("Disabled by the system", "已被系统禁用"),
            Some(StartupPolicy::NotInstalled) => self.local("Not installed", "未安装"),
            _ => self.local("Unknown", "未知"),
        };
        property(label, status)
    }

    fn save_report(&self, cx: &mut Context<Self>) {
        let Some(report) = self.snapshot().map(|snapshot| snapshot.report()) else {
            return;
        };
        let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
            .map(std::path::PathBuf::from)
            .unwrap_or_default();
        let choice = cx.prompt_for_new_path(&home, Some("rusttier-diagnostics.json"));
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
                        let button = Button::new(SharedString::from(format!("probe-{}", id)))
                            .label(if network.name.is_empty() {
                                id.clone()
                            } else {
                                format!("{} · {id}", network.name)
                            });
                        let button = if selected == Some(id.as_str()) {
                            button.primary()
                        } else {
                            button.outline()
                        };
                        button.on_click(cx.listener(move |view, _, _, cx| {
                            view.selected_network = Some(id.clone());
                            cx.notify();
                        }))
                    })),
            )
            .child(
                div()
                    .flex()
                    .gap_2()
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(Input::new(&self.probe_address)),
                    )
                    .child(div().w(px(155.)).child(Input::new(&self.probe_port)))
                    .child(
                        Button::new("probe-start")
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
            .on_click(cx.listener(|view, _, _, cx| {
                view.feedback = crate::platform::import(&view.state_dir, view.language, None)
                    .err()
                    .map(|error| error.to_string());
                cx.notify();
            }))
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
                    .on_click(cx.listener(|view, _, _, cx| view.import(false, None, cx))),
            );
        };
        let target_running =
            self.snapshot().is_some() || self.data.service == Some(Status::Running);
        let replacing = report
            .previous_address
            .as_ref()
            .is_some_and(|previous| previous != &report.address);
        section
            .child(
                div()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(self.strings.import_title),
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
                            .label(self.local("Apply import", "应用导入"))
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
        let previous = apply.then(|| self.migration.take()).flatten();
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

fn property(label: &'static str, value: impl Into<SharedString>) -> Div {
    div()
        .flex()
        .gap_3()
        .text_sm()
        .child(div().w(px(128.)).child(label))
        .child(value.into())
}

#[cfg(windows)]
fn authorization(view: &DesktopView, cx: &Context<DesktopView>) -> Option<Button> {
    Some(
        Button::new("authorize")
            .outline()
            .label(view.strings.authorize)
            .on_click(cx.listener(|view, _, _, cx| {
                view.feedback = crate::platform::authorize(&view.state_dir, view.language)
                    .err()
                    .map(|error| error.to_string());
                cx.notify();
            })),
    )
}

#[cfg(unix)]
fn authorization(_: &DesktopView, _: &Context<DesktopView>) -> Option<Button> {
    None
}
