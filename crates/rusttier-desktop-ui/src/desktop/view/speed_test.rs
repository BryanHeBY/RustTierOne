//! Share the traffic controls and gauges between peer and physical Moon tests.

use std::collections::BTreeSet;

use gpui_kit::base::Selectable;
use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::{ActiveTheme, Disableable, Icon, Sizable, WindowExt};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;
use rusttier_management_client::peer_speed_test::{
    PeerSpeedTestReply, PeerSpeedTestRequest, PeerSpeedTestSupport, PeerSpeedTestTransfer,
};

use super::DesktopView;
use crate::management::{
    Action, Network, Peer, PeerSpeedTestState, SpeedSupportState, SpeedTestDestination,
};

const RATE_LIMIT: u32 = 524_288;
const DURATIONS: [u32; 3] = [2, 5, 10];

pub(super) fn authorized_for_speed_test(network: &Network) -> bool {
    network.enabled.unwrap_or(true) && network.status == "OK"
}

struct Selection {
    network: String,
    seconds: u32,
    endpoint: Option<usize>,
}

pub(super) struct SpeedTestChoice {
    pub(super) destination: SpeedTestDestination,
    pub(super) label: String,
    pub(super) detail: String,
}

impl DesktopView {
    pub(super) fn speed_support_state(&self, peer: &str) -> Option<SpeedSupportState> {
        self.data.speed_support.get(peer).copied()
    }

    pub(super) fn supports_speed_test(&self, peer: &str, exact: bool) -> bool {
        matches!(self.speed_support_state(peer), Some(SpeedSupportState::Complete(PeerSpeedTestSupport::Confirmed { moon_endpoint })) if !exact || moon_endpoint)
    }

    pub(super) fn check_speed_support(
        &mut self,
        mut peers: Vec<String>,
        retry: bool,
        cx: &mut Context<Self>,
    ) {
        let Some(snapshot) = self.snapshot().filter(|snapshot| {
            snapshot.peer_speed_test && snapshot.networks.iter().any(authorized_for_speed_test)
        }) else {
            return;
        };
        peers.retain(|peer| {
            peer != &snapshot.status.address
                && match self.speed_support_state(peer) {
                    Some(SpeedSupportState::Checking(_)) => false,
                    Some(SpeedSupportState::Complete(_)) => retry,
                    None => true,
                }
        });
        if !peers.is_empty() {
            self.send(
                Action::CheckSpeedSupport {
                    node: snapshot.status.address.clone(),
                    peers,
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
        let known: BTreeSet<String> = peer
            .network_ips
            .iter()
            .map(|entry| entry.network_id.clone())
            .collect();
        let title = peer.display_name.as_ref().map_or_else(
            || peer.address.clone(),
            |name| format!("{name} · {}", peer.address),
        );
        let choice = SpeedTestChoice {
            destination: SpeedTestDestination::Peer(peer.address),
            label: String::new(),
            detail: String::new(),
        };
        self.open_speed_test(title, vec![choice], known, window, cx);
    }

    pub(super) fn open_speed_test(
        &self,
        title: String,
        choices: Vec<SpeedTestChoice>,
        known: BTreeSet<String>,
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
        let authorized: Vec<_> = snapshot
            .networks
            .iter()
            .filter(|network| authorized_for_speed_test(network))
            .collect();
        let shared = authorized
            .iter()
            .any(|network| known.contains(network.id.as_str()));
        let networks: Vec<_> = authorized
            .into_iter()
            .filter(|network| !shared || known.contains(network.id.as_str()))
            .map(|network| (network.id.clone(), network.name.clone()))
            .collect();
        let Some((default, _)) = networks.first() else {
            return;
        };
        let selection = cx.new(|_| Selection {
            network: default.clone(),
            seconds: DURATIONS[0],
            endpoint: (choices.len() == 1).then_some(0),
        });
        let view = cx.weak_entity();
        window.open_dialog(cx, move |dialog, _, cx| {
            let Some(view) = view.upgrade() else {
                return dialog;
            };
            view.update(cx, |view, cx| {
                let current = selection.read(cx);
                let busy = matches!(view.data.speed_test, Some((_, PeerSpeedTestState::Running)));
                let target = current.endpoint.map(|index| &choices[index].destination);
                let supported = target.is_some_and(|target| match target {
                    SpeedTestDestination::Peer(peer) => view.supports_speed_test(peer, false),
                    SpeedTestDestination::Moon { root, .. } => view.supports_speed_test(root, true),
                });
                let status = view
                    .data
                    .speed_test
                    .as_ref()
                    .filter(|(destination, _)| Some(destination) == target)
                    .map(|(_, status)| status);
                let report = match status {
                    Some(PeerSpeedTestState::Complete(Ok(PeerSpeedTestReply::Complete {
                        report,
                    }))) => Some(report),
                    _ => None,
                };
                let theme = cx.theme();
                let options = PeerSpeedTestRequest {
                    network_id: Some(current.network.clone()),
                    duration_ms: Some(current.seconds * 1000),
                    max_bytes_per_second: Some(RATE_LIMIT),
                    max_bytes_per_direction: Some(RATE_LIMIT * current.seconds),
                };
                let target = target.cloned();
                dialog
                    .title(view.local("Deep speed test", "深度测速"))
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
                                                .on_click(move |_, window, cx| {
                                                    form.update(cx, |form, cx| {
                                                        form.endpoint = Some(index);
                                                        cx.notify();
                                                    });
                                                    window.refresh();
                                                }),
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
                            .children(networks.iter().enumerate().map(|(index, (id, name))| {
                                let form = selection.clone();
                                let id = id.clone();
                                let caption = if name.is_empty() {
                                    id.clone()
                                } else {
                                    format!("{name} · {id}")
                                };
                                Button::new(("speed-network", index))
                                    .small()
                                    .outline()
                                    .selected(id == current.network)
                                    .disabled(busy)
                                    .label(caption)
                                    .on_click(move |_, window, cx| {
                                        form.update(cx, |form, cx| {
                                            form.network.clone_from(&id);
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
                            .child(view.local(
                                "Application throughput up to 4.19 Mbit/s",
                                "应用层吞吐上限 4.19 Mbit/s",
                            )),
                    )
                    .child(
                        div()
                            .flex()
                            .gap_2()
                            .child(gauge(
                                view,
                                view.local("Download", "下载"),
                                report.map(|r| &r.download),
                                theme.success,
                                cx,
                            ))
                            .child(gauge(
                                view,
                                view.local("Upload", "上传"),
                                report.map(|r| &r.upload),
                                theme.info,
                                cx,
                            )),
                    )
                    .when_some(report, |dialog, report| {
                        dialog
                            .child(div().text_sm().child(format!(
                                "{} {:.1} ms · {} {}",
                                view.local("Round trip", "往返延迟"),
                                report.rtt_ms,
                                view.local("Network", "网络"),
                                report.network_id,
                            )))
                            .when_some(report.moon_endpoint.as_ref(), |dialog, endpoint| {
                                dialog.child(
                                    div().text_sm().child(format!(
                                        "{} · {}",
                                        endpoint.endpoint, endpoint.address
                                    )),
                                )
                            })
                    })
                    .when_some(test_message(view, status, busy), |dialog, message| {
                        dialog.child(div().text_sm().child(message))
                    })
                    .footer(
                        Button::new("run-peer-speed-test")
                            .primary()
                            .icon(Icon::default().path("icons/gauge.svg"))
                            .label(view.local("Start deep speed test", "开始深度测速"))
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
    use PeerSpeedTestReply as Reply;
    let text = match status {
        None if busy => view.local("Another speed test is running…", "另一项测速正在运行…"),
        None | Some(PeerSpeedTestState::Complete(Ok(Reply::Complete { .. }))) => return None,
        Some(PeerSpeedTestState::Running) => {
            view.local("Measuring the peer path…", "正在测量对端路径…")
        }
        Some(PeerSpeedTestState::Complete(Err(error))) => return Some(error.clone()),
        Some(PeerSpeedTestState::Complete(Ok(reply))) => match reply {
            Reply::SharedNetworkRequired | Reply::Unauthorized => view.local(
                "A shared authorized network is required.",
                "测速需要双方已获授权的共享网络。",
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

fn gauge(
    view: &DesktopView,
    title: &'static str,
    transfer: Option<&PeerSpeedTestTransfer>,
    color: Hsla,
    cx: &App,
) -> Div {
    let theme = cx.theme();
    let track = theme.border;
    let fraction = transfer.map_or(0., |value| {
        value.bits_per_second / (8. * f64::from(RATE_LIMIT))
    });
    let value = transfer.map_or_else(
        || "—".to_owned(),
        |value| format!("{:.2}", value.bits_per_second / 1e6),
    );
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
        .when_some(transfer, |gauge, transfer| {
            gauge.child(
                div()
                    .text_xs()
                    .text_color(theme.muted_foreground)
                    .child(format!(
                        "{:.1} {} · {:.2} MiB",
                        transfer.duration_ms / 1000.,
                        view.local("s", "秒"),
                        transfer.bytes_received as f64 / 1_048_576.
                    )),
            )
        })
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
