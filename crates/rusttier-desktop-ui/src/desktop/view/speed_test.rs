//! Share the traffic controls and gauges between peer and physical Moon tests.

use std::collections::VecDeque;

use gpui_kit::base::Selectable;
use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::{ActiveTheme, Disableable, Icon, Sizable, WindowExt};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;
use rusttier_management_client::peer_speed_test::{
    PeerMeasurementReply, PeerMeasurementReport, PeerSpeedTestPhase, PeerSpeedTestRequest,
    PeerSpeedTestSupport, PeerSpeedTestTransfer,
};

use super::DesktopView;
use crate::management::{
    Action, Network, Peer, PeerSpeedTestState, RateSample, SpeedSupportState, SpeedSupportTarget,
    SpeedTestDestination, SpeedTrace,
};

const DURATIONS: [u32; 3] = [2, 5, 10];

pub(super) fn authorized_for_speed_test(network: &Network) -> bool {
    network.enabled.unwrap_or(true) && network.status == "OK"
}

struct Selection {
    network: Option<String>,
    seconds: u32,
    endpoint: Option<usize>,
    cancellation: Option<tokio::sync::watch::Sender<()>>,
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
            cancellation: Some(tokio::sync::watch::channel(()).0),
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
                let duration_ms = current.seconds * 1000;
                let run = view.data.speed_test.as_ref().filter(|run| {
                    run.matches_selection(target, current.network.as_deref(), duration_ms)
                });
                let status = run.map(|run| &run.state);
                let empty_trace = SpeedTrace::default();
                let trace = run.map_or(&empty_trace, |run| &run.trace);
                let active = matches!(status, Some(PeerSpeedTestState::Running));
                let report = run.and_then(|run| run.confirmed_report());
                let completed_report = run.and_then(|run| run.completed_report());
                let rate_scale = display_rate_scale(
                    trace
                        .download
                        .iter()
                        .chain(&trace.upload)
                        .map(|sample| sample.bits_per_second)
                        .chain(
                            report
                                .into_iter()
                                .flat_map(|report| [&report.download, &report.upload])
                                .filter_map(|result| result.as_ref())
                                .map(|result| result.bits_per_second),
                        ),
                );
                let theme = cx.theme();
                let options = PeerSpeedTestRequest {
                    network_id: current.network.clone(),
                    duration_ms: Some(duration_ms),
                    max_bytes_per_second: None,
                    max_bytes_per_direction: None,
                };
                let target = target.cloned();
                let dismissal = selection.clone();
                let start_selection = selection.clone();
                dialog
                    .title(view.local("Speed test", "测速"))
                    .on_close(move |_, _, cx| {
                        dismissal.update(cx, |selection, _| {
                            selection.cancellation.take();
                        });
                    })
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
                    .child(speed_metrics_panel(
                        |english, chinese| view.local(english, chinese),
                        trace,
                        report,
                        duration_ms,
                        rate_scale,
                        !active && status.is_some(),
                        cx,
                    ))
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
                                } else if completed_report.is_some() {
                                    view.local("Measurement complete", "测速完成")
                                } else {
                                    view.local("Ready to measure", "准备测速")
                                }
                                .to_owned()
                            })),
                    )
                    .when_some(trace.loaded_latency_ms, |dialog, ms| {
                        dialog.child(div().text_xs().text_color(theme.muted_foreground).child(
                            format!(
                                "{}: {ms:.1} ms",
                                view.local("Latest loaded RTT", "最近一次负载延迟"),
                            ),
                        ))
                    })
                    .when_some(completed_report, |dialog, report| {
                        dialog.child(div().text_xs().text_color(theme.muted_foreground).child(
                            format!("{}: {}", view.local("Network", "网络"), report.network_id),
                        ))
                    })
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
                    .footer(
                        Button::new("run-peer-speed-test")
                            .primary()
                            .icon(Icon::default().path("icons/gauge.svg"))
                            .label(view.local("Start speed test", "开始测速"))
                            .disabled(busy || !supported)
                            .on_click(cx.listener(move |view, _, _, cx| {
                                if let Some(target) = &target
                                    && let Some(cancellation) =
                                        &start_selection.read(cx).cancellation
                                {
                                    view.send(
                                        Action::TestSpeed(
                                            target.clone(),
                                            options.clone(),
                                            cancellation.subscribe(),
                                        ),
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

fn download_color(cx: &App) -> Hsla {
    if cx.theme().mode.is_dark() {
        rgb(0x9a96d5).into()
    } else {
        rgb(0x6262a5).into()
    }
}

fn speed_metrics_panel(
    local: impl Fn(&'static str, &'static str) -> &'static str + Copy,
    trace: &SpeedTrace,
    report: Option<&PeerMeasurementReport>,
    duration_ms: u32,
    rate_scale: f64,
    settled: bool,
    cx: &App,
) -> Div {
    let theme = cx.theme();
    div()
        .flex()
        .flex_col()
        .gap_2()
        .child(
            div()
                .flex()
                .gap_2()
                .child(latency_metric(
                    local("Latency", "延迟"),
                    report.map(|report| report.rtt_ms).or(trace.rtt_ms),
                    cx,
                ))
                .child(latency_metric(
                    local("Jitter", "抖动"),
                    report.map_or(trace.jitter_ms, |report| report.jitter_ms),
                    cx,
                )),
        )
        .child(
            div()
                .flex()
                .gap_2()
                .child(gauge(
                    GaugeReading {
                        title: local("Download", "下载"),
                        transfer: report.and_then(|r| r.download.as_ref()),
                        samples: &trace.download,
                        duration_ms,
                        historical: settled
                            || direction_samples_settled(
                                trace,
                                PeerSpeedTestPhase::Download,
                                duration_ms,
                            ),
                        final_caption: local("Average received", "实收均速"),
                        live_caption: local("Live received", "实时接收"),
                        last_caption: local("Last sample", "末次采样"),
                        progress: direction_progress(
                            trace,
                            PeerSpeedTestPhase::Download,
                            duration_ms,
                            report.is_some_and(|r| r.download.is_some()),
                        ),
                        color: download_color(cx),
                        rate_scale,
                    },
                    cx,
                ))
                .child(gauge(
                    GaugeReading {
                        title: local("Upload", "上传"),
                        transfer: report.and_then(|r| r.upload.as_ref()),
                        samples: &trace.upload,
                        duration_ms,
                        historical: settled
                            || direction_samples_settled(
                                trace,
                                PeerSpeedTestPhase::Upload,
                                duration_ms,
                            ),
                        final_caption: local("Peer-received average", "对端实收均速"),
                        live_caption: local("Live local send", "实时发送"),
                        last_caption: local("Last sample", "末次采样"),
                        progress: direction_progress(
                            trace,
                            PeerSpeedTestPhase::Upload,
                            duration_ms,
                            report.is_some_and(|r| r.upload.is_some()),
                        ),
                        color: theme.muted_foreground,
                        rate_scale,
                    },
                    cx,
                )),
        )
        .child(speed_chart(local, trace, duration_ms, rate_scale, cx))
}

fn latency_metric(label: &'static str, sample: Option<f64>, cx: &App) -> Div {
    let accent: Hsla = if cx.theme().mode.is_dark() {
        rgb(0xd68d8e).into()
    } else {
        rgb(0xa75f60).into()
    };
    div()
        .flex_1()
        .flex()
        .flex_col()
        .items_center()
        .min_w_0()
        .child(div().text_size(px(16.)).text_center().child(label))
        .child(
            div().h(px(42.)).flex().items_center().child(
                div()
                    .relative()
                    .text_size(px(32.))
                    .font_weight(FontWeight::LIGHT)
                    .text_color(accent)
                    .child(sample.map_or_else(|| "—".to_owned(), |ms| format!("{ms:.1}")))
                    .when(sample.is_some(), |value| {
                        value.child(
                            div()
                                .absolute()
                                .left_full()
                                .w(px(24.))
                                .bottom(px(5.))
                                .ml_1()
                                .text_xs()
                                .font_weight(FontWeight::NORMAL)
                                .text_color(cx.theme().muted_foreground)
                                .child("ms"),
                        )
                    }),
            ),
        )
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

fn direction_samples_settled(
    trace: &SpeedTrace,
    direction: PeerSpeedTestPhase,
    duration_ms: u32,
) -> bool {
    trace.finished_directions.contains(&direction)
        || (trace.phase == Some(direction) && trace.phase_elapsed_ms >= f64::from(duration_ms))
}

// A shared display scale, not a traffic cap: both gauges and the trace use
// rounded steps so the scale only changes when the run crosses one.
fn display_rate_scale(samples: impl IntoIterator<Item = f64>) -> f64 {
    let peak = samples
        .into_iter()
        .filter(|rate| rate.is_finite())
        .fold(1_000_000., f64::max);
    let decade = 10_f64.powf(peak.log10().floor());
    [1., 2., 5., 10.]
        .into_iter()
        .map(|step| step * decade)
        .find(|maximum| *maximum >= peak && maximum.is_finite())
        .unwrap_or(peak)
}

struct GaugeReading<'a> {
    title: &'static str,
    transfer: Option<&'a PeerSpeedTestTransfer>,
    samples: &'a VecDeque<RateSample>,
    duration_ms: u32,
    historical: bool,
    final_caption: &'static str,
    live_caption: &'static str,
    last_caption: &'static str,
    progress: f32,
    color: Hsla,
    rate_scale: f64,
}

fn gauge_rate(
    transfer: Option<&PeerSpeedTestTransfer>,
    samples: &VecDeque<RateSample>,
    duration_ms: u32,
) -> Option<f64> {
    if let Some(transfer) = transfer {
        // A measured zero in the final or confirmed partial response is authoritative.
        return Some(transfer.bits_per_second);
    }
    // Late drain samples still belong in the graph but cannot replace the
    // newest reading inside the selected measurement window, including zero.
    let deadline = f64::from(duration_ms);
    samples
        .iter()
        .rev()
        .find(|sample| sample.elapsed_ms <= deadline)
        .map(|sample| sample.bits_per_second)
}

fn display_rate_value(rate: Option<f64>) -> String {
    rate.map_or_else(
        || "—".to_owned(),
        |value| {
            let mbps = value / 1e6;
            if mbps > 0. && mbps < 0.01 {
                "<0.01".to_owned()
            } else {
                format!("{mbps:.2}")
            }
        },
    )
}

fn gauge(reading: GaugeReading<'_>, cx: &App) -> Div {
    let GaugeReading {
        title,
        transfer,
        samples,
        duration_ms,
        historical,
        final_caption,
        live_caption,
        last_caption,
        progress,
        color,
        rate_scale,
    } = reading;
    let theme = cx.theme();
    let track = theme.border;
    let rate = gauge_rate(transfer, samples, duration_ms);
    let caption = if transfer.is_some() {
        final_caption
    } else if rate.is_none() {
        ""
    } else if historical {
        last_caption
    } else {
        live_caption
    };
    let fraction = rate.map_or(0., |value| value / rate_scale);
    let value = display_rate_value(rate);
    div()
        .flex_1()
        .min_w_0()
        .flex()
        .flex_col()
        .items_center()
        .gap_2()
        .child(div().text_size(px(17.)).child(title))
        .child(
            div()
                .relative()
                .w_full()
                .h(px(108.))
                .child(
                    canvas(
                        |_, _, _| (),
                        move |bounds, _, window, _| {
                            let center = point(
                                bounds.origin.x + bounds.size.width / 2.,
                                bounds.origin.y + px(65.),
                            );
                            let radius = px(58.).min(bounds.size.width / 2. - px(6.));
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
                        .top(px(32.))
                        .flex()
                        .flex_col()
                        .items_center()
                        .child(
                            div()
                                .text_size(px(32.))
                                .font_weight(FontWeight::LIGHT)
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
            div().relative().w(relative(0.48)).h(px(3.)).child(
                div()
                    .absolute()
                    .left_0()
                    .top_0()
                    .h_full()
                    .w(relative(progress))
                    .bg(theme.muted_foreground.opacity(0.35)),
            ),
        )
        .child(
            div()
                .h(px(16.))
                .text_xs()
                .text_center()
                .text_color(theme.muted_foreground)
                .child(caption),
        )
}

fn chart_phase_order(trace: &SpeedTrace) -> [PeerSpeedTestPhase; 2] {
    use PeerSpeedTestPhase::{Download, Upload};
    let upload_first = trace.finished_directions.first().map_or(
        trace.phase == Some(Upload) && trace.download.is_empty(),
        |phase| *phase == Upload,
    );
    if upload_first {
        [Upload, Download]
    } else {
        [Download, Upload]
    }
}

fn chart_sample_x(slot: usize, elapsed_ms: f64, horizontal_max: f64) -> f32 {
    (slot as f32 + (elapsed_ms / horizontal_max).clamp(0., 1.) as f32) / 2.
}

fn speed_chart(
    local: impl Fn(&'static str, &'static str) -> &'static str,
    trace: &SpeedTrace,
    duration_ms: u32,
    vertical_max: f64,
    cx: &App,
) -> Div {
    let theme = cx.theme();
    let columns = chart_phase_order(trace).map(|phase| {
        if phase == PeerSpeedTestPhase::Upload {
            (
                trace.upload.clone(),
                theme.muted_foreground,
                local("Local upload", "本地发送"),
            )
        } else {
            (
                trace.download.clone(),
                download_color(cx),
                local("Download", "下载"),
            )
        }
    });
    let legends = columns.each_ref().map(|(_, color, label)| (*color, *label));
    let horizontal_max = columns
        .iter()
        .filter_map(|(series, _, _)| series.back())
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
                .justify_center()
                .text_xs()
                .child(local("Speed over time", "实时速率曲线")),
        )
        .child(
            div().relative().h(px(58.)).w_full().child(
                canvas(
                    |_, _, _| (),
                    move |bounds, _, window, _| {
                        let pad = px(4.);
                        let w = bounds.size.width - 2. * pad;
                        let h = bounds.size.height - 2. * pad;
                        if w <= px(0.) || h <= px(0.) {
                            return;
                        }
                        for (slot, (series, color, _)) in columns.iter().enumerate() {
                            let mut path = PathBuilder::stroke(px(2.));
                            for (i, sample) in series.iter().enumerate() {
                                let x = chart_sample_x(slot, sample.elapsed_ms, horizontal_max);
                                let y =
                                    (sample.bits_per_second / vertical_max).clamp(0., 1.) as f32;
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
                                        *color,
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
                                window.paint_path(path, *color);
                            }
                        }
                    },
                )
                .absolute()
                .inset_0(),
            ),
        )
        .child(
            div()
                .flex()
                .gap_2()
                .text_xs()
                .children(legends.map(|(color, label)| chart_legend(label, color))),
        )
}

fn chart_legend(label: &'static str, color: Hsla) -> Div {
    div()
        .flex_1()
        .min_w_0()
        .flex()
        .items_center()
        .justify_center()
        .gap_1()
        .child(div().w(px(12.)).h(px(2.)).bg(color))
        .child(div().text_color(color).child(label))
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
    let start = 161_f32;
    let sweep = 218. * fraction;
    let point_on_arc = |degrees: f32| {
        let (sin, cos) = degrees.to_radians().sin_cos();
        point(center.x + radius * cos, center.y + radius * sin)
    };
    let mut arc = PathBuilder::stroke(px(7.));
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
    use super::{direction_samples_settled, display_rate_value};

    #[test]
    fn gauge_freezes_at_window_boundary_but_preserves_raw_late_graph_samples() {
        use PeerSpeedTestPhase::{Download, Upload};
        let mut trace = SpeedTrace {
            phase: Some(Download),
            phase_elapsed_ms: 1999.,
            download: [RateSample {
                elapsed_ms: 1999.,
                bits_per_second: 2500.,
            }]
            .into(),
            ..Default::default()
        };
        assert!(!direction_samples_settled(&trace, Download, 2_000));
        assert_eq!(gauge_rate(None, &trace.download, 2_000), Some(2500.));
        trace.phase_elapsed_ms = 3_750.;
        trace.download.extend([
            RateSample {
                elapsed_ms: 2_001.,
                bits_per_second: 0.,
            },
            RateSample {
                elapsed_ms: 3_750.,
                bits_per_second: 50_000_000.,
            },
        ]);
        assert!(direction_samples_settled(&trace, Download, 2_000));
        assert!(!direction_samples_settled(&trace, Upload, 2_000));
        assert_eq!(gauge_rate(None, &trace.download, 2_000), Some(2500.));
        assert_eq!(trace.download[1].bits_per_second, 0.);
        assert_eq!(trace.download[2].bits_per_second, 50_000_000.);
        trace.download.insert(
            1,
            RateSample {
                elapsed_ms: 2_000.,
                bits_per_second: 0.,
            },
        );
        assert_eq!(gauge_rate(None, &trace.download, 2_000), Some(0.));
        assert_eq!(gauge_rate(None, &trace.download, 5_000), Some(50_000_000.));
        assert_eq!(gauge_rate(None, &trace.download, 500), None);
        assert_eq!(display_rate_value(Some(2500.)), "<0.01");
        assert_eq!(display_rate_value(Some(0.)), "0.00");
        assert_eq!(display_rate_value(None), "—");
    }

    use super::{
        PeerSpeedTestPhase, PeerSpeedTestTransfer, RateSample, SpeedTrace, chart_phase_order,
        chart_sample_x, direction_progress, display_rate_scale, gauge_rate,
    };

    #[test]
    fn chart_binds_each_legend_to_its_own_phase_and_never_crosses_columns() {
        use PeerSpeedTestPhase::{Download, Upload};
        let mut trace = SpeedTrace::default();
        assert_eq!(chart_phase_order(&trace), [Download, Upload]);
        trace.finished_directions.push(Download);
        trace.phase = Some(Upload);
        assert_eq!(chart_phase_order(&trace), [Download, Upload]);
        trace.finished_directions[0] = Upload;
        trace.phase = Some(Download);
        assert_eq!(chart_phase_order(&trace), [Upload, Download]);
        assert_eq!(chart_sample_x(0, 500., 2_000.), 0.125);
        assert_eq!(chart_sample_x(0, 2_200., 2_000.), 0.5);
        assert_eq!(chart_sample_x(1, 0., 2_000.), 0.5);
        assert_eq!(chart_sample_x(1, 500., 2_000.), 0.625);
        assert_eq!(chart_sample_x(1, 2_200., 2_000.), 1.);
    }

    #[test]
    fn confirmed_delivered_result_overrides_any_live_reading() {
        let samples = [
            RateSample {
                elapsed_ms: 100.,
                bits_per_second: 20_000_000.,
            },
            RateSample {
                elapsed_ms: 200.,
                bits_per_second: 0.,
            },
        ]
        .into();
        assert_eq!(gauge_rate(None, &samples, 200), Some(0.));
        assert_eq!(gauge_rate(None, &samples, 199), Some(20_000_000.));
        let mut transfer = PeerSpeedTestTransfer {
            bytes_received: 250_000,
            bytes_sent: 300_000,
            duration_ms: 200.,
            bits_per_second: 10_000_000.,
        };
        assert_eq!(
            gauge_rate(Some(&transfer), &samples, 199),
            Some(10_000_000.)
        );
        transfer.bits_per_second = 0.;
        assert_eq!(gauge_rate(Some(&transfer), &samples, 199), Some(0.));
        assert_eq!(gauge_rate(None, &Default::default(), 200), None);
    }

    #[test]
    fn scale_treats_fast_transfers_as_measurements_not_a_fixed_throughput_ceiling() {
        assert_eq!(display_rate_scale([]), 1_000_000.);
        assert_eq!(display_rate_scale([f64::NAN, f64::INFINITY]), 1_000_000.);
        assert_eq!(display_rate_scale([4_194_304., 298_000_000.]), 500_000_000.);
        assert_eq!(display_rate_scale([0., 10_000_000.]), 10_000_000.);
    }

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
