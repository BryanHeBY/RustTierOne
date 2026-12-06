//! Share the traffic controls and gauges between peer and physical Moon tests.

use gpui_kit::base::Selectable;
use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::{ActiveTheme, Disableable, Icon, Sizable, WindowExt};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;
use rusttier_management_client::peer_speed_test::{
    PeerMeasurementReply, PeerSpeedTestPhase, PeerSpeedTestRequest, PeerSpeedTestSupport,
    PeerSpeedTestTransfer,
};

use super::DesktopView;
use crate::management::{
    Action, Network, Peer, PeerSpeedTestState, RateSample, SpeedSupportState, SpeedSupportTarget,
    SpeedTestDestination, SpeedTrace,
};

const RATE_LIMIT: u32 = 524_288;
const DURATIONS: [u32; 3] = [2, 5, 10];

pub(super) fn authorized_for_speed_test(network: &Network) -> bool {
    network.enabled.unwrap_or(true) && network.status == "OK"
}

struct Selection {
    network: Option<String>,
    seconds: u32,
    endpoint: Option<usize>,
}

#[derive(Clone)]
pub(super) struct SpeedTestChoice {
    pub(super) destination: SpeedTestDestination,
    pub(super) label: String,
    pub(super) detail: String,
}

impl DesktopView {
    pub(super) fn speed_support_state(&self, peer: &str) -> Option<SpeedSupportState> {
        self.data.speed_support_state(&SpeedSupportTarget {
            peer: peer.to_owned(),
            network: None,
        })
    }

    pub(super) fn check_speed_support(
        &mut self,
        peers: Vec<String>,
        retry: bool,
        cx: &mut Context<Self>,
    ) {
        let targets = peers
            .into_iter()
            .map(|peer| SpeedSupportTarget {
                peer,
                network: None,
            })
            .collect();
        self.check_speed_targets(targets, retry, cx);
    }

    fn check_speed_targets(
        &mut self,
        mut targets: Vec<SpeedSupportTarget>,
        retry: bool,
        cx: &mut Context<Self>,
    ) {
        let Some(snapshot) = self.snapshot().filter(|snapshot| {
            snapshot.peer_speed_test && snapshot.networks.iter().any(authorized_for_speed_test)
        }) else {
            return;
        };
        targets.retain(|target| {
            target.peer != snapshot.status.address
                && target.network.as_ref().is_none_or(|id| {
                    snapshot
                        .networks
                        .iter()
                        .any(|network| &network.id == id && authorized_for_speed_test(network))
                })
                && match self.data.speed_support_state(target) {
                    Some(SpeedSupportState::Checking(_)) => false,
                    Some(SpeedSupportState::Complete(_)) => retry,
                    None => true,
                }
        });
        if !targets.is_empty() {
            self.send(
                Action::CheckSpeedSupport {
                    node: snapshot.status.address.clone(),
                    targets,
                    retry,
                },
                cx,
            );
        }
    }

    pub(super) fn open_peer_speed_test(
        &mut self,
        peer: Peer,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let title = peer.display_name.as_ref().map_or_else(
            || peer.address.clone(),
            |name| format!("{name} · {}", peer.address),
        );
        let choice = SpeedTestChoice {
            destination: SpeedTestDestination::Peer(peer.address),
            label: String::new(),
            detail: String::new(),
        };
        self.open_speed_test(title, vec![choice], window, cx);
    }

    pub(super) fn open_speed_test(
        &mut self,
        title: String,
        choices: Vec<SpeedTestChoice>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(snapshot) = self.snapshot() else {
            return;
        };
        if choices.is_empty() {
            return;
        }
        let moon = choices
            .first()
            .is_some_and(|choice| matches!(choice.destination, SpeedTestDestination::Moon { .. }));
        let mut networks: Vec<_> = snapshot
            .networks
            .iter()
            .filter(|network| authorized_for_speed_test(network))
            .map(|network| {
                let caption = if network.name.is_empty() {
                    network.id.clone()
                } else {
                    format!("{} · {}", network.name, network.id)
                };
                (Some(network.id.clone()), caption)
            })
            .collect();
        if networks.is_empty() {
            return;
        }
        networks.insert(0, (None, self.local("Automatic", "自动选择").to_owned()));
        let selection = cx.new(|_| Selection {
            network: None,
            seconds: DURATIONS[0],
            endpoint: (choices.len() == 1).then_some(0),
        });
        if moon && choices.len() == 1 {
            self.check_speed_targets(vec![choices[0].destination.support_target(None)], false, cx);
        }
        let view = cx.weak_entity();
        window.open_dialog(cx, move |dialog, _, cx| {
            let Some(view) = view.upgrade() else {
                return dialog;
            };
            view.update(cx, |view, cx| {
                let current = selection.read(cx);
                let busy = view
                    .data
                    .speed_test
                    .as_ref()
                    .is_some_and(|run| run.state == PeerSpeedTestState::Running);
                let target = current.endpoint.map(|index| &choices[index].destination);
                let support_target =
                    target.map(|target| target.support_target(current.network.clone()));
                let support = support_target
                    .as_ref()
                    .and_then(|target| view.data.speed_support_state(target));
                let supported = support.is_some_and(|state| state.supports(moon))
                    || (moon
                        && support
                            == Some(SpeedSupportState::Complete(
                                PeerSpeedTestSupport::Unconfirmed,
                            )));
                let run = view.data.speed_test.as_ref().filter(|run| {
                    Some(&run.destination) == target && run.network == current.network
                });
                let status = run.map(|run| &run.state);
                let empty_trace = SpeedTrace::default();
                let trace = run.map_or(&empty_trace, |run| &run.trace);
                let duration_ms = run.map_or(current.seconds * 1000, |run| run.duration_ms);
                let active = matches!(status, Some(PeerSpeedTestState::Running));
                let report = match status {
                    Some(PeerSpeedTestState::Complete(Ok(PeerMeasurementReply::Complete {
                        report,
                    }))) => Some(report),
                    _ => None,
                };
                let theme = cx.theme();
                let options = PeerSpeedTestRequest {
                    network_id: current.network.clone(),
                    duration_ms: Some(current.seconds * 1000),
                    max_bytes_per_second: None,
                    max_bytes_per_direction: None,
                };
                let target = target.cloned();
                dialog
                    .title(view.local("Speed test", "测速"))
                    .child(
                        div()
                            .text_sm()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(title.clone()),
                    )
                    .child(
                        div()
                            .text_sm()
                            .text_color(theme.muted_foreground)
                            .child(if moon {
                                view.local("Measure one physical endpoint", "测量一个物理端点")
                            } else {
                                view.local(
                                    "Current peer path · shared network",
                                    "当前对端路径 · 共享网络",
                                )
                            }),
                    )
                    .when(moon, |dialog| {
                        dialog.child(
                            div()
                                .id("moon-speed-targets")
                                .max_h(px(146.))
                                .overflow_y_scroll()
                                .flex()
                                .flex_col()
                                .gap_2()
                                .children(choices.iter().enumerate().map(|(index, choice)| {
                                    let form = selection.clone();
                                    let auth =
                                        choice.destination.support_target(current.network.clone());
                                    div()
                                        .flex()
                                        .flex_col()
                                        .gap_1()
                                        .child(
                                            Button::new(("moon-speed-endpoint", index))
                                                .small()
                                                .outline()
                                                .selected(current.endpoint == Some(index))
                                                .disabled(busy)
                                                .label(choice.label.clone())
                                                .on_click(cx.listener(
                                                    move |view, _, window, cx| {
                                                        form.update(cx, |form, cx| {
                                                            form.endpoint = Some(index);
                                                            cx.notify();
                                                        });
                                                        view.check_speed_targets(
                                                            vec![auth.clone()],
                                                            false,
                                                            cx,
                                                        );
                                                        window.refresh();
                                                    },
                                                )),
                                        )
                                        .child(
                                            div()
                                                .text_xs()
                                                .text_color(theme.muted_foreground)
                                                .child(choice.detail.clone()),
                                        )
                                })),
                        )
                    })
                    .child(
                        div()
                            .text_sm()
                            .child(view.local("Authorize through network", "授权网络")),
                    )
                    .child(
                        div()
                            .id("speed-test-networks")
                            .max_h(px(124.))
                            .overflow_y_scroll()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .children(networks.iter().enumerate().map(|(index, (id, caption))| {
                                let form = selection.clone();
                                let id = id.clone();
                                let auth = target
                                    .as_ref()
                                    .map(|target| target.support_target(id.clone()));
                                Button::new(("speed-network", index))
                                    .small()
                                    .outline()
                                    .selected(id == current.network)
                                    .disabled(busy)
                                    .label(caption.clone())
                                    .on_click(cx.listener(move |view, _, window, cx| {
                                        form.update(cx, |form, cx| {
                                            form.network.clone_from(&id);
                                            cx.notify();
                                        });
                                        if let Some(auth) = &auth {
                                            view.check_speed_targets(vec![auth.clone()], false, cx);
                                        }
                                        window.refresh();
                                    }))
                            })),
                    )
                    .when_some(support_target.filter(|_| !supported), |dialog, target| {
                        let checking = matches!(support, Some(SpeedSupportState::Checking(_)));
                        let message = match support {
                            Some(SpeedSupportState::Checking(_)) => {
                                view.local("Checking support…", "正在确认支持…")
                            }
                            Some(SpeedSupportState::Complete(
                                PeerSpeedTestSupport::Unauthorized
                                | PeerSpeedTestSupport::SharedNetworkRequired,
                            )) => view.local(
                                "Shared network authorization is unverified.",
                                "尚未验证所选网络的共享授权。",
                            ),
                            Some(SpeedSupportState::Complete(
                                PeerSpeedTestSupport::Confirmed { .. },
                            )) => view.local(
                                "The root did not confirm exact endpoint testing.",
                                "根节点未确认支持指定端点测速。",
                            ),
                            _ => view.local("Peer support is unconfirmed.", "对端支持尚未确认。"),
                        };
                        dialog.child(
                            div()
                                .flex()
                                .items_center()
                                .gap_2()
                                .text_sm()
                                .child(message)
                                .child(
                                    Button::new("check-speed-network")
                                        .small()
                                        .outline()
                                        .disabled(busy || checking)
                                        .label(view.local("Check support", "检查支持情况"))
                                        .on_click(cx.listener(move |view, _, _, cx| {
                                            view.check_speed_targets(
                                                vec![target.clone()],
                                                true,
                                                cx,
                                            );
                                        })),
                                ),
                        )
                    })
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap_2()
                            .text_sm()
                            .child(view.local("Time per direction", "单向测试时间"))
                            .children(DURATIONS.into_iter().map(|seconds| {
                                let form = selection.clone();
                                Button::new(("speed-duration", seconds as usize))
                                    .small()
                                    .outline()
                                    .selected(seconds == current.seconds)
                                    .disabled(busy)
                                    .label(format!("{seconds} {}", view.local("s", "秒")))
                                    .on_click(move |_, window, cx| {
                                        form.update(cx, |form, cx| {
                                            form.seconds = seconds;
                                            cx.notify();
                                        });
                                        window.refresh();
                                    })
                            })),
                    )
                    .child(
                        div()
                            .text_sm()
                            .text_color(theme.muted_foreground)
                            .child(format!(
                                "{} {:.2} Mbit/s",
                                view.local("Application throughput cap", "应用层吞吐上限"),
                                8. * f64::from(RATE_LIMIT) / 1e6,
                            )),
                    )
                    .child(
                        div()
                            .text_sm()
                            .child(test_message(view, status, busy).unwrap_or_else(|| {
                                if active {
                                    match trace.phase {
                                        None => view.local("Connecting…", "正在连接…"),
                                        Some(PeerSpeedTestPhase::Latency) => view.local(
                                            "Measuring latency and jitter…",
                                            "正在测量延迟和抖动…",
                                        ),
                                        Some(PeerSpeedTestPhase::Download) => {
                                            view.local("Measuring download…", "正在测量下载…")
                                        }
                                        Some(PeerSpeedTestPhase::Upload) => {
                                            view.local("Measuring upload…", "正在测量上传…")
                                        }
                                    }
                                } else if report.is_some() {
                                    view.local("Measurement complete", "测速完成")
                                } else {
                                    view.local("Ready to measure", "准备测速")
                                }
                                .to_owned()
                            })),
                    )
                    .child(
                        div()
                            .flex()
                            .gap_4()
                            .text_sm()
                            .child(latency_metric(
                                view.local("Latency", "延迟"),
                                report.map(|report| report.rtt_ms).or(trace.rtt_ms),
                            ))
                            .child(latency_metric(
                                view.local("Jitter", "抖动"),
                                report
                                    .and_then(|report| report.jitter_ms)
                                    .or(trace.jitter_ms),
                            ))
                            .child(latency_metric(
                                view.local("Latest loaded RTT", "最近一次负载延迟"),
                                trace.loaded_latency_ms,
                            )),
                    )
                    .child(
                        div()
                            .flex()
                            .gap_2()
                            .child(gauge(
                                view,
                                GaugeReading {
                                    title: view.local("Download", "下载"),
                                    transfer: report.and_then(|r| r.download.as_ref()),
                                    sample: trace.download.back(),
                                    progress: direction_progress(
                                        trace,
                                        PeerSpeedTestPhase::Download,
                                        duration_ms,
                                        report.is_some_and(|r| r.download.is_some()),
                                    ),
                                    color: theme.success,
                                },
                                cx,
                            ))
                            .child(gauge(
                                view,
                                GaugeReading {
                                    title: view.local("Upload", "上传"),
                                    transfer: report.and_then(|r| r.upload.as_ref()),
                                    sample: trace.upload.back(),
                                    progress: direction_progress(
                                        trace,
                                        PeerSpeedTestPhase::Upload,
                                        duration_ms,
                                        report.is_some_and(|r| r.upload.is_some()),
                                    ),
                                    color: theme.info,
                                },
                                cx,
                            )),
                    )
                    .child(speed_chart(view, trace, duration_ms, cx))
                    .child(div().text_sm().text_color(theme.muted_foreground).child(
                        if report.is_some() {
                            view.local("Upload received by peer", "上传为对端实收")
                        } else {
                            view.local("Live upload sent locally", "实时上传为本地发送")
                        },
                    ))
                    .child(div().text_sm().text_color(theme.muted_foreground).child(
                        report.map_or_else(
                            || view.local("Network: —", "网络：—").to_owned(),
                            |report| {
                                format!("{}: {}", view.local("Network", "网络"), report.network_id)
                            },
                        ),
                    ))
                    .child(
                        div().text_sm().text_color(theme.muted_foreground).child(
                            report
                                .and_then(|report| report.moon_endpoint.as_ref())
                                .map_or_else(
                                    || "—".to_owned(),
                                    |endpoint| {
                                        format!("{} · {}", endpoint.endpoint, endpoint.address)
                                    },
                                ),
                        ),
                    )
                    .footer(
                        Button::new("run-peer-speed-test")
                            .primary()
                            .icon(Icon::default().path("icons/gauge.svg"))
                            .label(view.local("Start speed test", "开始测速"))
                            .disabled(busy || !supported)
                            .on_click(cx.listener(move |view, _, _, cx| {
                                if let Some(target) = &target {
                                    view.send(
                                        Action::TestSpeed(target.clone(), options.clone()),
                                        cx,
                                    );
                                }
                            })),
                    )
            })
        });
    }
}

fn test_message(
    view: &DesktopView,
    status: Option<&PeerSpeedTestState>,
    busy: bool,
) -> Option<String> {
    use PeerMeasurementReply as Reply;
    let text = match status {
        None if busy => view.local("Another speed test is running…", "另一项测速正在运行…"),
        None | Some(PeerSpeedTestState::Complete(Ok(Reply::Complete { .. }))) => return None,
        Some(PeerSpeedTestState::Running) => return None,
        Some(PeerSpeedTestState::Complete(Err(error)))
            if error.contains("the local service does not support client-controlled measurement") =>
        {
            view.local(
                "Update the local RustTierOne service to use this speed test.",
                "请升级本机 RustTierOne 服务以使用此测速功能。",
            )
        }
        Some(PeerSpeedTestState::Complete(Err(error))) => return Some(error.clone()),
        Some(PeerSpeedTestState::Complete(Ok(reply))) => match reply {
            Reply::SharedNetworkRequired | Reply::Unauthorized => view.local(
                "A shared authorized network is required.",
                "测速需要双方已获授权的共享网络。",
            ),
            Reply::MeasurementUnconfirmed => view.local(
                "Could not confirm that the peer supports independent measurements. Update the peer or retry.",
                "未能确认对端支持独立测速。请升级对端或重试。",
            ),
            Reply::Unavailable => view.local(
                "The peer's speed test responder is unavailable.",
                "对端测速响应服务不可用。",
            ),
            Reply::Busy => view.local("The speed test responder is busy.", "测速响应服务正忙。"),
            Reply::TimedOut => view.local("The measurement timed out.", "测速超时。"),
            Reply::Cancelled => view.local("The measurement was cancelled.", "测速已取消。"),
            Reply::InvalidOptions => {
                view.local("The measurement limits are invalid.", "测速限制无效。")
            }
            Reply::Complete { .. } => return None,
        },
    };
    Some(text.to_owned())
}

fn latency_metric(label: &'static str, sample: Option<f64>) -> Div {
    div().flex_1().child(format!(
        "{label}: {}",
        sample.map_or_else(|| "—".to_owned(), |ms| format!("{ms:.1} ms"))
    ))
}

fn direction_progress(
    trace: &SpeedTrace,
    direction: PeerSpeedTestPhase,
    duration_ms: u32,
    complete: bool,
) -> f32 {
    if complete || trace.finished_directions.contains(&direction) {
        return 1.;
    }
    if trace.phase != Some(direction) {
        return 0.;
    }
    (trace.phase_elapsed_ms / f64::from(duration_ms.max(1))).clamp(0., 1.) as f32
}

struct GaugeReading<'a> {
    title: &'static str,
    transfer: Option<&'a PeerSpeedTestTransfer>,
    sample: Option<&'a RateSample>,
    progress: f32,
    color: Hsla,
}

fn gauge(view: &DesktopView, reading: GaugeReading<'_>, cx: &App) -> Div {
    let GaugeReading {
        title,
        transfer,
        sample,
        progress,
        color,
    } = reading;
    let theme = cx.theme();
    let track = theme.border;
    let rate = transfer
        .map(|value| value.bits_per_second)
        .or_else(|| sample.map(|sample| sample.bits_per_second));
    let fraction = rate.map_or(0., |value| value / (8. * f64::from(RATE_LIMIT)));
    let value = rate.map_or_else(|| "—".to_owned(), |value| format!("{:.2}", value / 1e6));
    div()
        .flex_1()
        .min_w_0()
        .flex()
        .flex_col()
        .items_center()
        .rounded_md()
        .border_1()
        .border_color(track)
        .p_2()
        .gap_1()
        .child(div().text_sm().text_color(color).child(title))
        .child(
            div()
                .relative()
                .w_full()
                .h(px(101.))
                .child(
                    canvas(
                        |_, _, _| (),
                        move |bounds, _, window, _| {
                            let center = point(
                                bounds.origin.x + bounds.size.width / 2.,
                                bounds.origin.y + px(57.),
                            );
                            let radius = px(43.).min(bounds.size.width / 2. - px(6.));
                            if radius > px(0.) {
                                speed_arc(window, center, radius, 1., track);
                                speed_arc(
                                    window,
                                    center,
                                    radius,
                                    fraction.clamp(0., 1.) as f32,
                                    color,
                                );
                            }
                        },
                    )
                    .absolute()
                    .inset_0(),
                )
                .child(
                    div()
                        .absolute()
                        .left_0()
                        .right_0()
                        .top(px(37.))
                        .flex()
                        .flex_col()
                        .items_center()
                        .child(
                            div()
                                .text_xl()
                                .font_weight(FontWeight::SEMIBOLD)
                                .child(value),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child("Mbit/s"),
                        ),
                ),
        )
        .child(
            div()
                .relative()
                .w_full()
                .h(px(3.))
                .rounded_full()
                .bg(track)
                .child(
                    div()
                        .absolute()
                        .left_0()
                        .top_0()
                        .h_full()
                        .w(relative(progress))
                        .rounded_full()
                        .bg(theme.muted_foreground),
                ),
        )
        .child(
            div()
                .text_xs()
                .text_color(theme.muted_foreground)
                .child(transfer.map_or_else(
                    || "—".to_owned(),
                    |transfer| {
                        format!(
                            "{:.1} {} · {:.2} MiB",
                            transfer.duration_ms / 1000.,
                            view.local("s", "秒"),
                            transfer.bytes_received as f64 / 1_048_576.
                        )
                    },
                )),
        )
}

fn speed_chart(view: &DesktopView, trace: &SpeedTrace, duration_ms: u32, cx: &App) -> Div {
    let theme = cx.theme();
    let (upload_color, download_color, border) = (theme.info, theme.success, theme.border);
    let upload = trace.upload.clone();
    let download = trace.download.clone();
    let rate_limit = 8. * f64::from(RATE_LIMIT);
    let vertical_max = upload
        .iter()
        .chain(&download)
        .fold(rate_limit, |max, sample| max.max(sample.bits_per_second));
    let horizontal_max = upload
        .back()
        .iter()
        .chain(download.back().iter())
        .fold(f64::from(duration_ms.max(1)), |max, sample| {
            max.max(sample.elapsed_ms)
        });
    div()
        .flex()
        .flex_col()
        .gap_1()
        .child(
            div()
                .flex()
                .flex_wrap()
                .gap_2()
                .text_xs()
                .child(view.local("Speed over time", "实时速率曲线"))
                .child(
                    div()
                        .text_color(download_color)
                        .child(view.local("Download", "下载")),
                )
                .child(
                    div()
                        .text_color(upload_color)
                        .child(view.local("Local upload", "本地发送")),
                ),
        )
        .child(
            div()
                .relative()
                .h(px(58.))
                .w_full()
                .rounded_md()
                .border_1()
                .border_color(border)
                .child(
                    canvas(
                        |_, _, _| (),
                        move |bounds, _, window, _| {
                            let pad = px(4.);
                            let w = bounds.size.width - 2. * pad;
                            let h = bounds.size.height - 2. * pad;
                            if w <= px(0.) || h <= px(0.) {
                                return;
                            }
                            for (series, color) in
                                [(&download, download_color), (&upload, upload_color)]
                            {
                                let mut path = PathBuilder::stroke(px(2.));
                                for (i, sample) in series.iter().enumerate() {
                                    let x =
                                        (sample.elapsed_ms / horizontal_max).clamp(0., 1.) as f32;
                                    let y = (sample.bits_per_second / vertical_max).clamp(0., 1.)
                                        as f32;
                                    let p = point(
                                        bounds.origin.x + pad + x * w,
                                        bounds.origin.y + pad + (1. - y) * h,
                                    );
                                    if series.len() == 1 {
                                        let radius = px(1.5);
                                        window.paint_quad(fill(
                                            Bounds::new(
                                                point(p.x - radius, p.y - radius),
                                                size(2. * radius, 2. * radius),
                                            ),
                                            color,
                                        ));
                                    } else if i == 0 {
                                        path.move_to(p)
                                    } else {
                                        path.line_to(p)
                                    }
                                }
                                if series.len() > 1
                                    && let Ok(path) = path.build()
                                {
                                    window.paint_path(path, color);
                                }
                            }
                        },
                    )
                    .absolute()
                    .inset_0(),
                ),
        )
}

fn speed_arc(
    window: &mut Window,
    center: Point<Pixels>,
    radius: Pixels,
    fraction: f32,
    color: Hsla,
) {
    if fraction <= 0. {
        return;
    }
    let start = 140_f32;
    let sweep = 260. * fraction;
    let point_on_arc = |degrees: f32| {
        let (sin, cos) = degrees.to_radians().sin_cos();
        point(center.x + radius * cos, center.y + radius * sin)
    };
    let mut arc = PathBuilder::stroke(px(5.));
    arc.move_to(point_on_arc(start));
    arc.arc_to(
        point(radius, radius),
        px(0.),
        sweep > 180.,
        true,
        point_on_arc(start + sweep),
    );
    if let Ok(path) = arc.build() {
        window.paint_path(path, color);
    }
}

#[cfg(test)]
mod tests {
    use super::{PeerSpeedTestPhase, SpeedTrace, direction_progress};

    #[test]
    fn both_directions_keep_their_own_progress_in_either_wire_order() {
        use PeerSpeedTestPhase::{Download, Upload};
        let mut trace = SpeedTrace::default();
        for direction in [Download, Upload] {
            assert_eq!(direction_progress(&trace, direction, 2_000, false), 0.);
        }
        for (first, second) in [(Download, Upload), (Upload, Download)] {
            trace.phase = Some(first);
            trace.phase_elapsed_ms = 500.;
            trace.finished_directions.clear();
            assert_eq!(direction_progress(&trace, first, 2_000, false), 0.25);
            assert_eq!(direction_progress(&trace, second, 2_000, false), 0.);
            trace.finished_directions.push(first);
            trace.phase = Some(second);
            assert_eq!(direction_progress(&trace, first, 2_000, false), 1.);
            assert_eq!(direction_progress(&trace, second, 2_000, false), 0.25);
            assert_eq!(direction_progress(&trace, second, 2_000, true), 1.);
        }
    }
}
