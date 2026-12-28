//! Share the traffic controls and gauges between peer and physical Moon tests.

use std::collections::VecDeque;

use gpui_kit::component::button::{Button, ButtonCustomVariant, ButtonVariants};
use gpui_kit::component::{ActiveTheme, Disableable, Icon, Sizable, WindowExt};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;
use rusttier_i18n::Language;
use rusttier_management_client::peer_speed_test::{
    MoonMeasurementFailure, PeerMeasurementReply, PeerMeasurementReport, PeerSpeedTestPhase,
    PeerSpeedTestRequest, PeerSpeedTestSupport, PeerSpeedTestTransfer, displayed_metric,
};

use super::DesktopView;
use crate::management::{
    Action, Network, Peer, PeerSpeedTestState, RateSample, SpeedSupportState, SpeedSupportTarget,
    SpeedTestDestination, SpeedTestRun, SpeedTrace,
};
use crate::strings::localized;

const DURATIONS: [u32; 3] = [2, 5, 10];
const MIB: u32 = 1024 * 1024;
// Keep graph, legends, and gauges in the same two columns even for legacy upload-first peers.
const SPEED_COLUMNS: [PeerSpeedTestPhase; 2] =
    [PeerSpeedTestPhase::Download, PeerSpeedTestPhase::Upload];
const SPEED_COLUMN_GAP: f32 = 8.;

// Keep the lavender action distinct from reachability badges and chart series.
fn speed_action_colors(dark: bool) -> (u32, [u32; 3]) {
    if dark {
        (0xEFDEFF, [0x49365F, 0x594272, 0x664E81])
    } else {
        (0x493060, [0xEDE0FA, 0xE3D2F4, 0xDCC7EF])
    }
}

// A single visual treatment for the same action, independent of entry point.
pub(super) fn speed_action(id: impl Into<ElementId>, cx: &App) -> Button {
    let (ink, [fill, hover, active]) = speed_action_colors(cx.theme().is_dark());
    Button::new(id)
        .small()
        .custom(
            ButtonCustomVariant::new(cx)
                .color(rgb(fill).into())
                .foreground(rgb(ink).into())
                .hover(rgb(hover).into())
                .active(rgb(active).into()),
        )
        .icon(Icon::default().path(crate::desktop::SPEED_ACTION_ICON))
}

// Keep repeated choice controls quieter than a dialog's primary action.
pub(super) fn compact_choice(button: Button, selected: bool, cx: &App) -> Button {
    let button = button.small();
    if selected {
        let (ink, fill, hover, pressed) = if cx.theme().is_dark() {
            (0xD8E9FF, 0x294359, 0x32546F, 0x3B607D)
        } else {
            (0x173751, 0xDDEBFA, 0xCDDFF1, 0xBED4EB)
        };
        button.custom(
            ButtonCustomVariant::new(cx)
                .color(rgb(fill).into())
                .foreground(rgb(ink).into())
                .hover(rgb(hover).into())
                .active(rgb(pressed).into()),
        )
    } else {
        button.outline()
    }
}

pub(super) fn authorized_for_speed_test(network: &Network) -> bool {
    network.authorized_for_speed_test()
}

struct Selection {
    network: Option<String>,
    seconds: u32,
    limited: bool,
    endpoint: Option<usize>,
    cancellation: Option<tokio::sync::watch::Sender<()>>,
}

fn measurement_options(
    network_id: Option<String>,
    seconds: u32,
    limited: bool,
) -> PeerSpeedTestRequest {
    PeerSpeedTestRequest {
        network_id,
        duration_ms: Some(seconds * 1000),
        max_bytes_per_second: limited.then_some(MIB),
        // Match PeerSpeedTestOptions::with_duration_ms and its 8 MiB per-direction ceiling.
        max_bytes_per_direction: limited.then_some(seconds.min(8) * MIB),
    }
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
        let Some(snapshot) = self.snapshot() else {
            return;
        };
        targets.retain(|target| {
            target.allowed(snapshot)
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
            limited: false,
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
                let options =
                    measurement_options(current.network.clone(), current.seconds, current.limited);
                let run = view
                    .data
                    .speed_test
                    .as_ref()
                    .filter(|run| run.matches_selection(target, &options));
                let status = run.map(|run| &run.state);
                let empty_trace = SpeedTrace::default();
                let trace = run.map_or(&empty_trace, |run| &run.trace);
                let active = matches!(status, Some(PeerSpeedTestState::Running));
                let settled = terminal_unconfirmed(status);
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
                        settled,
                        cx,
                    ))
                    .child(div().text_sm().child(
                        test_message(view.language, status, busy, trace, report).unwrap_or_else(
                            || {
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
                            },
                        ),
                    ))
                    .when_some(trace.diagnostics.as_ref(), |dialog, diagnostics| {
                        let path = diagnostics
                            .selected_path
                            .as_ref()
                            .map(|p| (view.local("Selected path", "选定路径"), p))
                            .or_else(|| {
                                diagnostics.attempted_path.as_ref().map(|p| {
                                    (view.local("Last attempted path", "最后尝试的路径"), p)
                                })
                            });
                        dialog.when_some(path, |dialog, (label, path)| {
                            dialog.child(div().text_xs().text_color(theme.muted_foreground).child(
                                format!(
                                    "{label} · {} · {} → {}",
                                    path.interface.as_deref().unwrap_or_else(|| {
                                        view.local("Unknown interface", "未知接口")
                                    }),
                                    path.local,
                                    path.remote
                                ),
                            ))
                        })
                    })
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
                    .when(moon && choices.len() == 1, |dialog| {
                        dialog.child(
                            div()
                                .mt_3()
                                .pt_3()
                                .border_t_1()
                                .border_color(theme.border)
                                .flex()
                                .flex_wrap()
                                .items_center()
                                .gap_x_3()
                                .gap_y_1()
                                .text_sm()
                                .child(view.local("Endpoint", "端点"))
                                .child(
                                    div()
                                        .font_weight(FontWeight::MEDIUM)
                                        .child(choices[0].label.clone()),
                                )
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(theme.muted_foreground)
                                        .child(choices[0].detail.clone()),
                                ),
                        )
                    })
                    .when(moon && choices.len() > 1, |dialog| {
                        dialog.child(
                            div()
                                .id("moon-speed-targets")
                                .mt_2()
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
                                        .items_center()
                                        .gap_2()
                                        .child(
                                            compact_choice(
                                                Button::new(("moon-speed-endpoint", index)),
                                                current.endpoint == Some(index),
                                                cx,
                                            )
                                            .disabled(busy)
                                            .label(choice.label.clone())
                                            .on_click(
                                                cx.listener(move |view, _, window, cx| {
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
                                                }),
                                            ),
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
                            .id("speed-test-networks")
                            .max_h(px(124.))
                            .overflow_y_scroll()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .mt_2()
                            .gap_2()
                            .text_sm()
                            .child(view.local("Authorize through network", "授权网络"))
                            .children(networks.iter().enumerate().map(|(index, (id, caption))| {
                                let form = selection.clone();
                                let id = id.clone();
                                let auth = target
                                    .as_ref()
                                    .map(|target| target.support_target(id.clone()));
                                compact_choice(
                                    Button::new(("speed-network", index)),
                                    id == current.network,
                                    cx,
                                )
                                .disabled(busy)
                                .label(caption.clone())
                                .on_click(cx.listener(
                                    move |view, _, window, cx| {
                                        form.update(cx, |form, cx| {
                                            form.network.clone_from(&id);
                                            cx.notify();
                                        });
                                        if let Some(auth) = &auth {
                                            view.check_speed_targets(vec![auth.clone()], false, cx);
                                        }
                                        window.refresh();
                                    },
                                ))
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
                            .mt_2()
                            .child(view.local("Time per direction", "单向测试时间"))
                            .children(DURATIONS.into_iter().map(|seconds| {
                                let form = selection.clone();
                                compact_choice(
                                    Button::new(("speed-duration", seconds as usize)),
                                    seconds == current.seconds,
                                    cx,
                                )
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
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap_2()
                            .text_sm()
                            .mt_2()
                            .child(view.local("Speed limit", "速率上限"))
                            .children(
                                [
                                    (false, view.local("Unlimited", "不限速")),
                                    (true, "1 MiB/s"),
                                ]
                                .into_iter()
                                .map(|(limited, label)| {
                                    let form = selection.clone();
                                    compact_choice(
                                        Button::new(("speed-limit", usize::from(limited))),
                                        limited == current.limited,
                                        cx,
                                    )
                                    .disabled(busy)
                                    .label(label)
                                    .on_click(
                                        move |_, window, cx| {
                                            form.update(cx, |form, cx| {
                                                form.limited = limited;
                                                cx.notify();
                                            });
                                            window.refresh();
                                        },
                                    )
                                }),
                            )
                            .when_some(options.max_bytes_per_direction, |row, bytes| {
                                row.child(div().text_xs().text_color(theme.muted_foreground).child(
                                    format!(
                                        "{} {} MiB",
                                        view.local("Per direction", "单向上限"),
                                        bytes / MIB
                                    ),
                                ))
                            }),
                    )
                    .footer(
                        div()
                            .flex()
                            .items_center()
                            .justify_end()
                            .flex_wrap()
                            .gap_2()
                            .w_full()
                            .child(
                                Button::new("export-speed-diagnostics")
                                    .small()
                                    .outline()
                                    .label(view.local("Export diagnostics", "导出诊断"))
                                    .disabled(run.is_none())
                                    .on_click({
                                        let run = run.cloned();
                                        cx.listener(move |view, _, _, cx| {
                                            if let Some(run) = &run {
                                                view.save_diagnostic_json(
                                                    speed_diagnostics(run),
                                                    "rusttier-speed-diagnostics.json",
                                                    cx,
                                                );
                                            }
                                        })
                                    }),
                            )
                            .child(
                                speed_action("run-peer-speed-test", cx)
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
                            ),
                    )
            })
        });
    }
}

// Copy an allow-listed report, not the management JSON or arbitrary error text.
fn speed_diagnostics(run: &SpeedTestRun) -> String {
    encode_speed_diagnostics(
        &run.destination,
        &run.options,
        &run.state,
        &run.trace,
        run.confirmed_report(),
    )
}

fn encode_speed_diagnostics(
    destination: &SpeedTestDestination,
    options: &PeerSpeedTestRequest,
    state: &PeerSpeedTestState,
    trace: &SpeedTrace,
    report: Option<&PeerMeasurementReport>,
) -> String {
    use PeerMeasurementReply as Reply;
    use serde_json::json;
    let transport = match destination {
        SpeedTestDestination::Peer(_) => "peer",
        SpeedTestDestination::Moon { endpoint, .. } if endpoint.starts_with("tcp://") => "moon-tcp",
        SpeedTestDestination::Moon { .. } => "moon-udp",
    };
    let outcome = match state {
        PeerSpeedTestState::Running => None,
        PeerSpeedTestState::Complete(Err(_)) => Some("service"),
        PeerSpeedTestState::Complete(Ok(reply)) => Some(match reply {
            Reply::Complete { .. } => "complete",
            Reply::SharedNetworkRequired => "shared-network-required",
            Reply::Unauthorized => "unauthorized",
            Reply::Busy => "busy",
            Reply::Unavailable => "unavailable",
            Reply::MeasurementUnconfirmed => "measurement-unconfirmed",
            Reply::TimedOut => "timeout",
            Reply::Cancelled => "cancelled",
            Reply::InvalidOptions => "invalid",
        }),
    };
    let samples = |phase, samples: &VecDeque<RateSample>| {
        samples
            .iter()
            .map(|sample| {
                json!({
                    "kind": "progress",
                    "phase": phase,
                    "elapsedMs": sample.elapsed_ms,
                    "mbps": sample.bits_per_second / 1_000_000.,
                })
            })
            .collect::<Vec<_>>()
    };
    let mut events = samples("download", &trace.download);
    events.extend(samples("upload", &trace.upload));
    let direction = |transfer: Option<&PeerSpeedTestTransfer>| {
        transfer.map(|d| {
            json!({
                "bytesSent": d.bytes_sent,
                "bytesReceived": d.bytes_received,
                "durationMs": d.duration_ms,
                "mbps": d.bits_per_second / 1_000_000.,
            })
        })
    };
    let settled = terminal_unconfirmed(Some(state));
    let latency_ms = displayed_metric(report.map(|r| r.rtt_ms), trace.rtt_ms, settled);
    let jitter_ms = displayed_metric(report.and_then(|r| r.jitter_ms), trace.jitter_ms, settled);
    // A failed physical-path check may never emit a latency or transfer sample.
    let last_phase = match trace.phase {
        Some(phase) => json!(phase),
        None => json!(trace.diagnostics.as_ref().map(|d| &d.stage)),
    };
    let bundle = json!({
        "schemaVersion": 1,
        "platform": "desktop",
        "transport": transport,
        "directionDurationMs": options.duration_ms,
        "maxBytesPerSecond": options.max_bytes_per_second,
        "maxBytesPerDirection": options.max_bytes_per_direction,
        "lastPhase": last_phase,
        "lastPhaseElapsedMs": trace.phase.map(|_| trace.phase_elapsed_ms),
        "diagnostics": trace.diagnostics,
        "latencyMs": latency_ms,
        "jitterMs": jitter_ms,
        "liveLatencyMs": trace.rtt_ms,
        "liveJitterMs": trace.jitter_ms,
        "events": events,
        "terminal": outcome.map(|outcome| json!({
            "outcome": outcome,
            "latencyMs": report.map(|r| r.rtt_ms),
            "jitterMs": report.and_then(|r| r.jitter_ms),
            "download": direction(report.and_then(|r| r.download.as_ref())),
            "upload": direction(report.and_then(|r| r.upload.as_ref())),
        })),
    });
    serde_json::to_string_pretty(&bundle)
        .expect("speed diagnostics JSON contains only serializable values")
}

fn terminal_unconfirmed(status: Option<&PeerSpeedTestState>) -> bool {
    matches!(status, Some(PeerSpeedTestState::Complete(_)))
}

fn timed_out_phase(
    phase: Option<PeerSpeedTestPhase>,
    report: Option<&PeerMeasurementReport>,
) -> Option<PeerSpeedTestPhase> {
    let download_done = report.is_some_and(|report| report.download.is_some());
    let upload_done = report.is_some_and(|report| report.upload.is_some());
    match (phase, download_done, upload_done) {
        (_, true, true) => None,
        (_, true, false) => Some(PeerSpeedTestPhase::Upload),
        (Some(PeerSpeedTestPhase::Upload), false, true) => Some(PeerSpeedTestPhase::Download),
        (Some(PeerSpeedTestPhase::Upload), _, false) => Some(PeerSpeedTestPhase::Upload),
        (Some(PeerSpeedTestPhase::Download), false, _) => Some(PeerSpeedTestPhase::Download),
        _ => None,
    }
}

fn status_message(
    language: Language,
    status: Option<&PeerSpeedTestState>,
    busy: bool,
    phase: Option<PeerSpeedTestPhase>,
    report: Option<&PeerMeasurementReport>,
) -> Option<String> {
    use PeerMeasurementReply as Reply;
    let local = |en, zh| localized(language, en, zh);
    let text = match status {
        None if busy => local("Another speed test is running…", "另一项测速正在运行…"),
        None | Some(PeerSpeedTestState::Complete(Ok(Reply::Complete { .. }))) => return None,
        Some(PeerSpeedTestState::Running) => return None,
        Some(PeerSpeedTestState::Complete(Err(error)))
            if error
                .contains("the local service does not support client-controlled measurement") =>
        {
            local(
                "Update the local RustTierOne service to use this speed test.",
                "请升级本机 RustTierOne 服务以使用此测速功能。",
            )
        }
        Some(PeerSpeedTestState::Complete(Err(error))) => return Some(error.clone()),
        Some(PeerSpeedTestState::Complete(Ok(reply))) => match reply {
            Reply::SharedNetworkRequired | Reply::Unauthorized => local(
                "A shared authorized network is required.",
                "测速需要双方已获授权的共享网络。",
            ),
            Reply::MeasurementUnconfirmed => local(
                "The peer did not confirm the independent measurement.",
                "未收到对端的独立测速确认。",
            ),
            Reply::Unavailable => local(
                "The peer's speed test responder is unavailable.",
                "对端测速响应服务不可用。",
            ),
            Reply::Busy => local("The speed test responder is busy.", "测速响应服务正忙。"),
            Reply::TimedOut => match timed_out_phase(phase, report) {
                Some(PeerSpeedTestPhase::Upload) => local("Upload timed out.", "上传超时。"),
                Some(PeerSpeedTestPhase::Download) => local("Download timed out.", "下载超时。"),
                _ => local("The measurement timed out.", "测速超时。"),
            },
            Reply::Cancelled => local("The measurement was cancelled.", "测速已取消。"),
            Reply::InvalidOptions => local("The measurement limits are invalid.", "测速限制无效。"),
            Reply::Complete { .. } => return None,
        },
    };
    Some(text.to_owned())
}

fn test_message(
    language: Language,
    status: Option<&PeerSpeedTestState>,
    busy: bool,
    trace: &SpeedTrace,
    report: Option<&PeerMeasurementReport>,
) -> Option<String> {
    if let Some(PeerSpeedTestState::Complete(Ok(reply))) = status
        && !matches!(reply, PeerMeasurementReply::Complete { .. })
        && let Some(failure) = trace.diagnostics.as_ref().and_then(|d| d.path_failure())
    {
        use MoonMeasurementFailure::*;
        let chinese = match failure {
            ResolveFailed => "无法解析 Moon 端点地址。",
            Unsupported => "此 Moon 不支持独立测速。",
            NoDirectPath => "没有可用的 Moon 直连路径。",
            PathAuthenticationFailed => "已尝试的路径均未通过 Moon 身份验证。",
            PathChanged => "选定的 Moon 路径已改变或失效。",
            HandshakeTimeout => "Moon 测速握手超时。",
            HandshakeUnconfirmed => "未收到 Moon 的测速握手确认。",
            TransferFailed => "Moon 测速数据传输失败。",
        };
        return Some(localized(language, failure.message(), chinese).to_owned());
    }
    status_message(language, status, busy, trace.phase, report)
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
        .gap(px(SPEED_COLUMN_GAP))
        .child(
            div()
                .flex()
                .gap(px(SPEED_COLUMN_GAP))
                .child(latency_metric(
                    local("Latency", "延迟"),
                    displayed_metric(report.map(|report| report.rtt_ms), trace.rtt_ms, settled),
                    cx,
                ))
                .child(latency_metric(
                    local("Jitter", "抖动"),
                    displayed_metric(
                        report.and_then(|report| report.jitter_ms),
                        trace.jitter_ms,
                        settled,
                    ),
                    cx,
                )),
        )
        .child(
            div()
                .flex()
                .gap(px(SPEED_COLUMN_GAP))
                .child(gauge(
                    GaugeReading {
                        title: local("Download", "下载"),
                        transfer: report.and_then(|r| r.download.as_ref()),
                        samples: &trace.download,
                        duration_ms,
                        terminal_unconfirmed: settled,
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
                        terminal_unconfirmed: settled,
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
    terminal_unconfirmed: bool,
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
    terminal_unconfirmed: bool,
) -> Option<f64> {
    if let Some(transfer) = transfer {
        // A measured zero in the final or confirmed partial response is authoritative.
        return Some(transfer.bits_per_second);
    }
    if terminal_unconfirmed {
        // The graph retains samples, but an unconfirmed direction has no final rate.
        return None;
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
        terminal_unconfirmed,
        final_caption,
        live_caption,
        last_caption,
        progress,
        color,
        rate_scale,
    } = reading;
    let theme = cx.theme();
    let track = theme.border;
    let rate = gauge_rate(transfer, samples, duration_ms, terminal_unconfirmed);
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
            div()
                .relative()
                .w(relative(0.48))
                .h(px(3.))
                .bg(theme.border)
                .child(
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

fn chart_sample_fraction(elapsed_ms: f64, horizontal_max: f64) -> f32 {
    (elapsed_ms / horizontal_max).clamp(0., 1.) as f32
}

fn speed_chart(
    local: impl Fn(&'static str, &'static str) -> &'static str,
    trace: &SpeedTrace,
    duration_ms: u32,
    vertical_max: f64,
    cx: &App,
) -> Div {
    let theme = cx.theme();
    let columns = SPEED_COLUMNS.map(|phase| {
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
    let chart_track = theme.border;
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
                        let gap = px(SPEED_COLUMN_GAP);
                        let column_width = (bounds.size.width - gap) / 2.;
                        let w = column_width - 2. * pad;
                        let h = bounds.size.height - 2. * pad;
                        if w <= px(0.) || h <= px(0.) {
                            return;
                        }
                        for (slot, (series, color, _)) in columns.iter().enumerate() {
                            let left = bounds.origin.x + (column_width + gap) * slot as f32 + pad;
                            window.paint_quad(fill(
                                Bounds::new(
                                    point(left, bounds.origin.y + pad + h),
                                    size(w, px(1.)),
                                ),
                                chart_track,
                            ));
                            let mut path = PathBuilder::stroke(px(2.));
                            for (i, sample) in series.iter().enumerate() {
                                let x = chart_sample_fraction(sample.elapsed_ms, horizontal_max);
                                let y =
                                    (sample.bits_per_second / vertical_max).clamp(0., 1.) as f32;
                                let p = point(left + x * w, bounds.origin.y + pad + (1. - y) * h);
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
                .gap(px(SPEED_COLUMN_GAP))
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
    fn speed_action_text_is_legible_in_both_themes_and_interaction_states() {
        fn luminance(rgb: u32) -> f64 {
            [16, 8, 0]
                .into_iter()
                .zip([0.2126, 0.7152, 0.0722])
                .map(|(shift, weight)| {
                    let value = f64::from((rgb >> shift) & 0xff) / 255.;
                    weight
                        * if value <= 0.04045 {
                            value / 12.92
                        } else {
                            ((value + 0.055) / 1.055).powf(2.4)
                        }
                })
                .sum()
        }
        for dark in [false, true] {
            let (ink, backgrounds) = super::speed_action_colors(dark);
            let ink = luminance(ink);
            for bg in backgrounds.map(luminance) {
                assert!((ink.max(bg) + 0.05) / (ink.min(bg) + 0.05) >= 4.5);
            }
        }
    }

    #[test]
    fn optional_rate_limit_sets_a_valid_budget_for_each_duration_and_exports_only_limits() {
        use super::{
            PeerSpeedTestState, SpeedTestDestination, SpeedTrace, encode_speed_diagnostics,
            measurement_options,
        };
        for (seconds, cap) in [(2, 2_097_152), (5, 5_242_880), (10, 8_388_608)] {
            for limited in [false, true] {
                let options = measurement_options(Some("private-network".into()), seconds, limited);
                assert_eq!(options.duration_ms, Some(seconds * 1000));
                assert_eq!(options.max_bytes_per_second, limited.then_some(1_048_576));
                assert_eq!(options.max_bytes_per_direction, limited.then_some(cap));
                let logged = encode_speed_diagnostics(
                    &SpeedTestDestination::Peer("node".into()),
                    &options,
                    &PeerSpeedTestState::Running,
                    &SpeedTrace::default(),
                    None,
                );
                assert!(!logged.contains("private-network"));
                let json: serde_json::Value = serde_json::from_str(&logged).unwrap();
                assert_eq!(json["directionDurationMs"], seconds * 1000);
                assert_eq!(
                    json["maxBytesPerSecond"],
                    serde_json::json!(options.max_bytes_per_second)
                );
                assert_eq!(
                    json["maxBytesPerDirection"],
                    serde_json::json!(options.max_bytes_per_direction)
                );
            }
        }
    }

    #[test]
    fn moon_handshake_export_distinguishes_an_attempt_from_an_authenticated_path() {
        use super::{
            PeerMeasurementReply, PeerSpeedTestState, SpeedTestDestination, SpeedTrace,
            encode_speed_diagnostics,
        };
        use rusttier_management_client::peer_speed_test::{
            MoonMeasurementDiagnostics, MoonMeasurementPath,
        };
        let destination = SpeedTestDestination::Moon {
            world: "world-secret".into(),
            root: "root-secret".into(),
            endpoint: "udp://selected.example:9993".into(),
        };
        let path = MoonMeasurementPath {
            local: "192.0.2.1:40000".parse().unwrap(),
            remote: "198.51.100.2:9993".parse().unwrap(),
            socket_id: 13,
            interface: Some("test0".into()),
        };
        for (stage, reason, authenticated) in [
            ("verify-endpoint", "path-authentication-failed", false),
            ("handshake", "handshake-timeout", true),
        ] {
            let trace = SpeedTrace {
                diagnostics: Some(MoonMeasurementDiagnostics {
                    candidate_count: 5,
                    attempted_count: 2,
                    attempted_path: Some(path.clone()),
                    selected_path: authenticated.then(|| path.clone()),
                    stage: stage.into(),
                    reason: reason.into(),
                }),
                ..Default::default()
            };
            let state =
                PeerSpeedTestState::Complete(Ok(PeerMeasurementReply::MeasurementUnconfirmed));
            let logged = encode_speed_diagnostics(
                &destination,
                &super::measurement_options(None, 2, false),
                &state,
                &trace,
                None,
            );
            let json: serde_json::Value = serde_json::from_str(&logged).unwrap();
            assert_eq!(json["lastPhase"], stage);
            assert!(json["lastPhaseElapsedMs"].is_null());
            assert!(json["terminal"]["download"].is_null());
            assert!(json["terminal"]["upload"].is_null());
            assert!(json["latencyMs"].is_null());
            assert_eq!(json["events"], serde_json::json!([]));
            let diagnostics = &json["diagnostics"];
            assert_eq!(diagnostics["reason"], reason);
            assert_eq!(diagnostics["candidateCount"], 5);
            assert_eq!(diagnostics["attemptedPath"]["local"], "192.0.2.1:40000");
            assert_eq!(diagnostics["attemptedPath"]["remote"], "198.51.100.2:9993");
            assert_eq!(diagnostics["selectedPath"].is_object(), authenticated);
            assert!(!logged.contains("-secret"));
            assert!(!logged.contains("selected.example"));
        }
    }

    #[test]
    fn moon_failure_explanations_do_not_infer_unsupported_from_an_unconfirmed_reply() {
        use super::{Language, PeerMeasurementReply, PeerSpeedTestState, SpeedTrace, test_message};
        use rusttier_management_client::peer_speed_test::MoonMeasurementDiagnostics;
        let status = PeerSpeedTestState::Complete(Ok(PeerMeasurementReply::MeasurementUnconfirmed));
        for (code, zh) in [
            ("no-direct-path", "没有可用"),
            ("path-authentication-failed", "身份验证"),
            ("handshake-timeout", "握手超时"),
            ("handshake-unconfirmed", "握手确认"),
            ("path-changed", "失效"),
            ("transfer-failed", "传输失败"),
            ("unsupported", "不支持"),
            ("future-reason", "未收到对端"),
        ] {
            let trace = SpeedTrace {
                diagnostics: Some(MoonMeasurementDiagnostics {
                    reason: code.to_owned(),
                    ..Default::default()
                }),
                ..Default::default()
            };
            let message =
                |language| test_message(language, Some(&status), false, &trace, None).unwrap();
            assert!(message(Language::SimplifiedChinese).contains(zh));
            assert_eq!(
                message(Language::English).contains("does not support"),
                code == "unsupported"
            );
        }
    }

    #[test]
    fn diagnostics_keep_timeout_and_zero_without_endpoint_or_private_error() {
        use super::{
            PeerMeasurementReply, PeerSpeedTestPhase, PeerSpeedTestState, RateSample,
            SpeedTestDestination, SpeedTrace, encode_speed_diagnostics,
        };
        let destination = SpeedTestDestination::Moon {
            world: "world-secret".into(),
            root: "node-secret".into(),
            endpoint: "tcp://192.0.2.11:9993".into(),
        };
        let trace = SpeedTrace {
            phase: Some(PeerSpeedTestPhase::Download),
            download: [RateSample {
                elapsed_ms: 300.,
                bits_per_second: 0.,
            }]
            .into(),
            ..Default::default()
        };
        let state = PeerSpeedTestState::Complete(Ok(PeerMeasurementReply::TimedOut));
        let logged = encode_speed_diagnostics(
            &destination,
            &super::measurement_options(None, 2, false),
            &state,
            &trace,
            None,
        );
        let json: serde_json::Value = serde_json::from_str(&logged).unwrap();
        assert_eq!(json["transport"], "moon-tcp");
        assert_eq!(json["directionDurationMs"], 2000);
        assert_eq!(json["terminal"]["outcome"], "timeout");
        assert_eq!(json["events"][0]["mbps"].as_f64(), Some(0.));
        let state = PeerSpeedTestState::Complete(Err("controller-secret".into()));
        let errored = encode_speed_diagnostics(
            &destination,
            &super::measurement_options(None, 2, false),
            &state,
            &trace,
            None,
        );
        for secret in [
            "192.0.2.11",
            "world-secret",
            "node-secret",
            "controller-secret",
        ] {
            assert!(!logged.contains(secret));
            assert!(!errored.contains(secret));
        }
    }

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
        assert_eq!(gauge_rate(None, &trace.download, 2_000, false), Some(2500.));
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
        assert_eq!(gauge_rate(None, &trace.download, 2_000, false), Some(2500.));
        assert_eq!(trace.download[1].bits_per_second, 0.);
        assert_eq!(trace.download[2].bits_per_second, 50_000_000.);
        trace.download.insert(
            1,
            RateSample {
                elapsed_ms: 2_000.,
                bits_per_second: 0.,
            },
        );
        assert_eq!(gauge_rate(None, &trace.download, 2_000, false), Some(0.));
        assert_eq!(
            gauge_rate(None, &trace.download, 5_000, false),
            Some(50_000_000.)
        );
        assert_eq!(gauge_rate(None, &trace.download, 500, false), None);
        assert_eq!(display_rate_value(Some(2500.)), "<0.01");
        assert_eq!(display_rate_value(Some(0.)), "0.00");
        assert_eq!(display_rate_value(None), "—");
    }

    use super::{
        PeerSpeedTestPhase, PeerSpeedTestTransfer, RateSample, SPEED_COLUMNS, SpeedTrace,
        chart_sample_fraction, direction_progress, display_rate_scale, gauge_rate,
    };

    #[test]
    fn chart_binds_each_legend_to_its_own_phase_and_never_crosses_columns() {
        use PeerSpeedTestPhase::{Download, Upload};
        assert_eq!(SPEED_COLUMNS, [Download, Upload]);
        assert_eq!(chart_sample_fraction(-1., 2_000.), 0.);
        assert_eq!(chart_sample_fraction(0., 2_000.), 0.);
        assert_eq!(chart_sample_fraction(500., 2_000.), 0.25);
        assert_eq!(chart_sample_fraction(2_200., 2_000.), 1.);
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
        assert_eq!(gauge_rate(None, &samples, 200, false), Some(0.));
        assert_eq!(gauge_rate(None, &samples, 200, true), None);
        assert_eq!(gauge_rate(None, &samples, 199, true), None);
        assert_eq!(gauge_rate(None, &samples, 199, false), Some(20_000_000.));
        let mut transfer = PeerSpeedTestTransfer {
            bytes_received: 250_000,
            bytes_sent: 300_000,
            duration_ms: 200.,
            bits_per_second: 10_000_000.,
        };
        assert_eq!(
            gauge_rate(Some(&transfer), &samples, 199, false),
            Some(10_000_000.)
        );
        assert_eq!(
            gauge_rate(Some(&transfer), &samples, 200, true),
            Some(10_000_000.)
        );
        transfer.bits_per_second = 0.;
        assert_eq!(gauge_rate(Some(&transfer), &samples, 200, true), Some(0.));
        assert_eq!(gauge_rate(Some(&transfer), &samples, 199, false), Some(0.));
        assert_eq!(gauge_rate(None, &Default::default(), 200, false), None);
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

    #[test]
    fn unconfirmed_terminal_states_never_promote_live_samples_to_gauges() {
        use super::{
            Language, PeerMeasurementReply, PeerMeasurementReport, PeerSpeedTestState,
            status_message, terminal_unconfirmed,
        };
        assert!(!terminal_unconfirmed(None));
        assert!(!terminal_unconfirmed(Some(&PeerSpeedTestState::Running)));
        let samples = [RateSample {
            elapsed_ms: 100.,
            bits_per_second: 20_000_000.,
        }]
        .into();
        let report = PeerMeasurementReport {
            peer_id: "peer".into(),
            network_id: "network".into(),
            rtt_ms: 10.,
            jitter_ms: Some(1.),
            upload: None,
            download: Some(PeerSpeedTestTransfer {
                bytes_received: 0,
                bytes_sent: 10,
                duration_ms: 2_000.,
                bits_per_second: 0.,
            }),
            moon_endpoint: None,
        };
        for state in [
            PeerSpeedTestState::Complete(Ok(PeerMeasurementReply::TimedOut)),
            PeerSpeedTestState::Complete(Ok(PeerMeasurementReply::MeasurementUnconfirmed)),
            PeerSpeedTestState::Complete(Ok(PeerMeasurementReply::Cancelled)),
            PeerSpeedTestState::Complete(Ok(PeerMeasurementReply::Unauthorized)),
            PeerSpeedTestState::Complete(Ok(PeerMeasurementReply::Unavailable)),
            PeerSpeedTestState::Complete(Ok(PeerMeasurementReply::Busy)),
            PeerSpeedTestState::Complete(Ok(PeerMeasurementReply::Complete {
                report: Box::new(report.clone()),
            })),
            PeerSpeedTestState::Complete(Err("stream closed".into())),
        ] {
            assert!(terminal_unconfirmed(Some(&state)));
            assert_eq!(
                gauge_rate(None, &samples, 2_000, terminal_unconfirmed(Some(&state))),
                None
            );
            assert_eq!(
                gauge_rate(
                    report.download.as_ref(),
                    &samples,
                    2_000,
                    terminal_unconfirmed(Some(&state)),
                ),
                Some(0.)
            );
        }
        assert_eq!(
            status_message(
                Language::English,
                Some(&PeerSpeedTestState::Complete(Ok(
                    PeerMeasurementReply::Cancelled
                ))),
                false,
                Some(PeerSpeedTestPhase::Download),
                None,
            )
            .as_deref(),
            Some("The measurement was cancelled.")
        );
    }

    #[test]
    fn timeout_message_attributes_post_download_timeout_to_upload() {
        use super::{
            Language, PeerMeasurementReply, PeerMeasurementReport, PeerSpeedTestState,
            status_message,
        };
        use PeerSpeedTestPhase::{Download, Latency, Upload};
        let timed_out = PeerSpeedTestState::Complete(Ok(PeerMeasurementReply::TimedOut));
        let transfer = PeerSpeedTestTransfer {
            bytes_received: 1_000,
            bytes_sent: 1_000,
            duration_ms: 2_000.,
            bits_per_second: 4_000.,
        };
        let download_only = PeerMeasurementReport {
            peer_id: "peer".into(),
            network_id: "network".into(),
            rtt_ms: 10.,
            jitter_ms: Some(1.),
            download: Some(transfer.clone()),
            upload: None,
            moon_endpoint: None,
        };
        let upload_only = PeerMeasurementReport {
            download: None,
            upload: Some(transfer),
            ..download_only.clone()
        };
        assert_eq!(
            status_message(
                Language::English,
                Some(&timed_out),
                false,
                Some(Download),
                Some(&download_only),
            )
            .as_deref(),
            Some("Upload timed out.")
        );
        assert_eq!(
            status_message(
                Language::SimplifiedChinese,
                Some(&timed_out),
                false,
                Some(Download),
                Some(&download_only),
            )
            .as_deref(),
            Some("上传超时。")
        );
        assert_eq!(
            status_message(
                Language::English,
                Some(&timed_out),
                false,
                Some(Download),
                None,
            )
            .as_deref(),
            Some("Download timed out.")
        );
        assert_eq!(
            status_message(
                Language::SimplifiedChinese,
                Some(&timed_out),
                false,
                Some(Download),
                None,
            )
            .as_deref(),
            Some("下载超时。")
        );
        assert_eq!(
            status_message(
                Language::English,
                Some(&timed_out),
                false,
                Some(Upload),
                Some(&upload_only),
            )
            .as_deref(),
            Some("Download timed out.")
        );
        assert_eq!(
            status_message(
                Language::English,
                Some(&timed_out),
                false,
                Some(Latency),
                None,
            )
            .as_deref(),
            Some("The measurement timed out.")
        );
        assert_eq!(
            status_message(
                Language::SimplifiedChinese,
                Some(&timed_out),
                false,
                Some(Latency),
                None,
            )
            .as_deref(),
            Some("测速超时。")
        );
    }

    #[test]
    fn settled_panel_and_diagnostics_agree_on_missing_jitter_and_terminal_failures() {
        use super::{
            PeerMeasurementReply, PeerMeasurementReport, PeerSpeedTestState, SpeedTestDestination,
            SpeedTrace, displayed_metric, encode_speed_diagnostics,
        };

        let destination = SpeedTestDestination::Peer("peer".into());
        let trace = SpeedTrace {
            rtt_ms: Some(18.0),
            jitter_ms: Some(2.5),
            ..Default::default()
        };
        let report_without_jitter = PeerMeasurementReport {
            peer_id: "peer".into(),
            network_id: "network".into(),
            rtt_ms: 19.0,
            jitter_ms: None,
            upload: None,
            download: None,
            moon_endpoint: None,
        };
        let complete = PeerSpeedTestState::Complete(Ok(PeerMeasurementReply::Complete {
            report: Box::new(report_without_jitter.clone()),
        }));
        assert_eq!(
            displayed_metric(report_without_jitter.jitter_ms, trace.jitter_ms, true),
            None
        );
        let json: serde_json::Value = serde_json::from_str(&encode_speed_diagnostics(
            &destination,
            &super::measurement_options(None, 2, false),
            &complete,
            &trace,
            Some(&report_without_jitter),
        ))
        .unwrap();
        assert_eq!(json["latencyMs"], 19.0);
        assert!(json["jitterMs"].is_null());
        assert_eq!(json["terminal"]["latencyMs"], 19.0);
        assert!(json["terminal"]["jitterMs"].is_null());
        assert_eq!(json["liveLatencyMs"], 18.0);
        assert_eq!(json["liveJitterMs"], 2.5);

        // Terminal failure with no confirmed report clears both latency and jitter on panel and terminal JSON.
        let cancelled = PeerSpeedTestState::Complete(Ok(PeerMeasurementReply::Cancelled));
        assert_eq!(displayed_metric(None, trace.rtt_ms, true), None);
        assert_eq!(displayed_metric(None, trace.jitter_ms, true), None);
        let json: serde_json::Value = serde_json::from_str(&encode_speed_diagnostics(
            &destination,
            &super::measurement_options(None, 2, false),
            &cancelled,
            &trace,
            None,
        ))
        .unwrap();
        assert!(json["latencyMs"].is_null());
        assert!(json["jitterMs"].is_null());
        assert!(json["terminal"]["latencyMs"].is_null());
        assert!(json["terminal"]["jitterMs"].is_null());
    }
}
