//! Manage node-wide signed Moon definitions and pending orbits.

use std::{
    collections::BTreeSet,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
};

use gpui_kit::component::button::{Button, ButtonCustomVariant, ButtonVariants};
use gpui_kit::component::dialog::Dialog;
use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::component::{ActiveTheme, Disableable, Icon, Sizable, WindowExt};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;
use rusttier_i18n::Language;
use rusttier_management_client::moon_probe::{
    MoonPreference, MoonProbeOutcome, MoonProbeRequest, MoonProbeResult, MoonProbeTransport,
    MoonRootDefaultPath,
};

use super::values::{ChipRole, chip, copy_icon, value};
use super::{
    DesktopView,
    speed_test::{SpeedTestChoice, authorized_for_speed_test, speed_action},
    status_badge,
};
use crate::management::{
    Action, MoonEntry, MoonProbeState, MoonRoot, Peer, SpeedTestDestination, TimedMoonProbe,
};
use crate::strings::localized;

pub(super) struct MoonForm {
    seed: Entity<InputState>,
    world: Entity<InputState>,
    name: Entity<InputState>,
    error: Option<&'static str>,
    import: bool,
    file: Option<PathBuf>,
    expanded: Option<(String, String)>,
}

impl MoonForm {
    pub(super) fn new(
        language: Language,
        window: &mut Window,
        cx: &mut Context<DesktopView>,
    ) -> Self {
        let seed = cx.new(|cx| InputState::new(window, cx).placeholder("0123456789"));
        let hint = localized(language, "Same ID as the seed", "默认使用种子节点 ID");
        let world = cx.new(|cx| InputState::new(window, cx).placeholder(hint));
        let name = cx.new(|cx| InputState::new(window, cx));
        let world_input = world.clone();
        cx.subscribe_in(&seed, window, move |view, input, event, window, cx| {
            if matches!(event, InputEvent::Change) {
                let seed = input.read(cx).value();
                let placeholder = default_world(&seed).unwrap_or_else(|| hint.to_owned());
                world_input.update(cx, |world, cx| {
                    world.set_placeholder(placeholder, window, cx)
                });
                view.moon.error = None;
                cx.notify();
                window.refresh();
            }
        })
        .detach();
        Self {
            seed,
            world,
            name,
            error: None,
            import: false,
            file: None,
            expanded: None,
        }
    }
}

fn valid_hex(value: &str, lengths: &[usize]) -> bool {
    lengths.contains(&value.len())
        && value.bytes().all(|byte| byte.is_ascii_hexdigit())
        && value.bytes().any(|byte| byte != b'0')
}

fn default_world(seed: &str) -> Option<String> {
    let seed = seed.trim();
    valid_hex(seed, &[10]).then(|| format!("000000{}", seed.to_ascii_lowercase()))
}

fn root_endpoints(moon: &MoonEntry, root: &crate::management::MoonRoot) -> BTreeSet<String> {
    let id = root.identity.split(':').next().unwrap_or(&root.identity);
    root.stable_endpoints
        .iter()
        .filter_map(|endpoint| {
            let (host, port) = endpoint.split_once('/')?;
            let address = SocketAddr::new(host.parse::<IpAddr>().ok()?, port.parse().ok()?);
            Some(format!("udp://{address}"))
        })
        .chain(
            moon.rusttier_endpoints
                .get(id)
                .into_iter()
                .flatten()
                .cloned(),
        )
        .collect()
}

const DISCLOSURE_WIDTH: f32 = 28.;

struct MoonOverviewRow<'a> {
    root: &'a MoonRoot,
    id: &'a str,
    name: Option<&'a str>,
    default_path: Option<&'a MoonRootDefaultPath>,
    endpoints: BTreeSet<String>,
}

fn moon_overview_rows<'a>(moon: &'a MoonEntry, peers: &'a [Peer]) -> Vec<MoonOverviewRow<'a>> {
    if moon.waiting {
        return Vec::new();
    }
    let mut seen = BTreeSet::new();
    moon.roots
        .iter()
        .filter_map(|root| {
            let id = root.identity.split(':').next()?;
            if !seen.insert(id) {
                return None;
            }
            let name = peers
                .iter()
                .find(|peer| peer.address == id)
                .and_then(|peer| peer.display_name.as_deref())
                .filter(|name| !name.is_empty());
            let mut observed_paths = moon.default_paths.iter().filter(|path| path.root == id);
            let default_path = observed_paths
                .next()
                .filter(|first| observed_paths.all(|path| path == *first));
            Some(MoonOverviewRow {
                root,
                id,
                name,
                default_path,
                endpoints: root_endpoints(moon, root),
            })
        })
        .collect()
}

fn default_path_url(path: &MoonRootDefaultPath) -> String {
    let scheme = match path.transport {
        MoonProbeTransport::Tcp => "tcp",
        MoonProbeTransport::Udp => "udp",
    };
    format!("{scheme}://{}", path.address)
}

fn matching_transport(endpoint: &str, transport: MoonProbeTransport) -> Option<&str> {
    let (scheme, authority) = endpoint.split_once("://")?;
    match transport {
        MoonProbeTransport::Tcp if scheme == "tcp" => Some(authority),
        MoonProbeTransport::Udp if scheme == "udp" => Some(authority),
        _ => None,
    }
}

fn valid_path_sample(
    sample: &TimedMoonProbe,
    path: &MoonRootDefaultPath,
    now: std::time::Instant,
) -> bool {
    let result = &sample.row;
    result.root == path.root
        && result.outcome == MoonProbeOutcome::Verified
        && result.address == Some(path.address)
        && matching_transport(&result.endpoint, path.transport).is_some()
        && !sample.stale(now)
}

fn endpoint_count(
    endpoints: &BTreeSet<String>,
    default: Option<&MoonRootDefaultPath>,
    trusted: &[&TimedMoonProbe],
) -> (usize, bool) {
    let Some(path) = default else {
        return (endpoints.len(), false);
    };
    let matches = endpoints
        .iter()
        .filter(|endpoint| {
            let Some(authority) = matching_transport(endpoint, path.transport) else {
                return false;
            };
            match authority.parse::<SocketAddr>() {
                Ok(address) => address == path.address,
                Err(_) => trusted
                    .iter()
                    .any(|sample| sample.row.endpoint == **endpoint),
            }
        })
        .take(2)
        .count();
    if matches == 1 {
        (endpoints.len() - 1, true)
    } else {
        (endpoints.len(), false)
    }
}

fn endpoint_count_label(language: Language, (count, additional): (usize, bool)) -> String {
    if additional && count == 0 {
        return String::new();
    }
    let prefix = if additional { "+" } else { "" };
    let label = match (language, count) {
        (Language::English, 1) => "endpoint",
        (Language::English, _) => "endpoints",
        (Language::SimplifiedChinese, _) => "个端点",
    };
    format!("{prefix}{count} {label}")
}

fn exact_speed_choice(
    world: &str,
    root: &str,
    endpoint: &str,
    root_label: &str,
) -> SpeedTestChoice {
    SpeedTestChoice {
        destination: SpeedTestDestination::Moon {
            world: world.to_owned(),
            root: root.to_owned(),
            endpoint: endpoint.to_owned(),
        },
        label: endpoint.to_owned(),
        detail: format!("{root_label} {root}"),
    }
}

fn moon_column(weight: f32, child: impl IntoElement) -> Div {
    div()
        .flex()
        .items_center()
        .justify_center()
        .flex_basis(px(0.))
        .flex_grow(weight)
        .min_w_0()
        .text_center()
        .child(child)
}

fn preference_change(root: &str, endpoint: &str, preferred: bool) -> Option<MoonPreference> {
    (!preferred).then(|| MoonPreference {
        root: root.to_owned(),
        endpoint: endpoint.to_owned(),
    })
}

fn endpoint_outcome<'a>(
    rows: impl Iterator<Item = &'a MoonProbeResult>,
) -> (Option<MoonProbeOutcome>, Option<u64>) {
    let mut best = (None, None);
    for row in rows {
        if row.outcome == MoonProbeOutcome::Verified {
            best.0 = Some(row.outcome);
            if let Some(elapsed) = row.elapsed_ms {
                best.1 = Some(best.1.map_or(elapsed, |best: u64| best.min(elapsed)));
            }
        } else if best.0.is_none()
            || (row.outcome == MoonProbeOutcome::Unverified
                && best.0 != Some(MoonProbeOutcome::Verified))
        {
            best.0 = Some(row.outcome);
        }
    }
    best
}

impl DesktopView {
    pub(super) fn moon_section(&self, cx: &Context<Self>) -> Div {
        let moons = self.snapshot().and_then(|snapshot| snapshot.moons.as_ref());
        let content = match moons {
            Some(Ok(entries)) if !entries.is_empty() => div()
                .flex()
                .flex_col()
                .gap_2()
                .children(entries.iter().map(|entry| self.moon_row(entry, cx))),
            Some(Ok(_)) => div()
                .text_sm()
                .child(self.local("No Moons added", "尚未添加 Moon")),
            Some(Err(error)) => div().text_sm().child(error.clone()),
            None => div().text_sm().child(self.local(
                "Moon settings are available when the service is reachable.",
                "服务可访问后可管理 Moon。",
            )),
        };
        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(
                        div()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(self.local("Moon orbits", "Moon 入轨")),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .gap_2()
                            .child(self.refresh_peers_button(cx))
                            .child(
                                Button::new("add-moon")
                                    .small()
                                    .primary()
                                    .label(self.local("Add Moon", "添加 Moon"))
                                    .disabled(!matches!(moons, Some(Ok(_))))
                                    .on_click(cx.listener(|view, _, window, cx| {
                                        view.open_moon_form(window, cx)
                                    })),
                            ),
                    ),
            )
            .child(
                div()
                    .text_sm()
                    .text_color(cx.theme().muted_foreground)
                    .child(self.local(
                        "Shared by this node's networks.",
                        "本机加入的所有网络共用。",
                    )),
            )
            .child(content)
    }

    fn refresh_peers_button(&self, cx: &Context<Self>) -> Button {
        let accent: Hsla = if cx.theme().is_dark() {
            rgb(0x8ac8ff).into()
        } else {
            rgb(0x1b5d9b).into()
        };
        let style = ButtonCustomVariant::new(cx)
            .color(accent)
            .foreground(accent)
            .hover(accent.opacity(0.18))
            .active(accent.opacity(0.24));
        let busy = self.data.peers_refreshing || self.data.probing_moons();
        Button::new("refresh-peers-and-moons")
            .small()
            .custom(style)
            .outline()
            .icon(Icon::default().path("icons/rotate-cw.svg"))
            .label(if busy {
                self.local("Refreshing…", "刷新中…")
            } else {
                self.local("Refresh", "刷新")
            })
            .disabled(busy)
            .on_click(cx.listener(|view, _, _, cx| view.send(Action::RefreshPeers, cx)))
    }

    fn moon_row(&self, moon: &MoonEntry, cx: &Context<Self>) -> Stateful<Div> {
        let theme = cx.theme();
        let id = moon.id.clone();
        let rows = moon_overview_rows(
            moon,
            self.snapshot()
                .map_or(&[], |snapshot| snapshot.peers.as_slice()),
        );
        let (definition, tone) = if moon.waiting {
            (
                self.local("Waiting for signed definition", "等待签名定义"),
                theme.warning,
            )
        } else {
            (self.local("Definition loaded", "定义已加载"), theme.success)
        };
        let header = |en, zh| {
            div()
                .text_color(theme.muted_foreground)
                .child(self.local(en, zh))
        };
        let active = rows.iter().any(|row| row.default_path.is_some());
        div().id(format!("moon-world-{}", moon.id))
            .rounded_md()
            .border_1()
            .border_color(theme.border)
            .overflow_hidden()
            .child(div().flex().items_center().justify_between().gap_2().px_3().py_2()
                .child(div().min_w_0().flex().flex_wrap().items_center().gap_2()
                    .when(!moon.name.is_empty(), |row| row
                        .child(value("moon-world-name", moon.name.clone()).font_weight(FontWeight::SEMIBOLD))
                        .child("·"))
                    .child(value("moon-world-id", moon.id.clone()))
                    .child(status_badge(definition, tone, theme.foreground)))
                .child(Button::new("remove-moon-world")
                    .xsmall().ghost().label(self.local("Remove Moon", "移除 Moon"))
                    .on_click(cx.listener(move |view, _, window, cx| {
                        view.confirm_remove_moon(id.clone(), window, cx);
                    }))))
            .when(rows.is_empty(), |card| {
                card.when_some(moon.seed.as_deref(), |row, seed| {
                    row.child(div().flex().gap_1().px_3().pb_2().text_sm().text_color(theme.muted_foreground)
                        .child(self.local("Seed", "种子节点"))
                        .child(value("moon-world-seed", seed.to_owned())))
                })
            })
            .when(!rows.is_empty(), |card| card.child(
                div().flex().flex_col()
                    .child(div().flex().items_center().gap_1().bg(theme.muted).py_1().text_sm()
                        .child(div().w(px(DISCLOSURE_WIDTH)).flex_shrink_0())
                        .child(moon_column(1.05, header("Name", "名称")))
                        .child(moon_column(0.95, header("Node ID", "节点 ID")))
                        .child(moon_column(2.3, header("Default path", "默认路径")))
                        .child(moon_column(1.0, header("Status", "状态")))
                        .child(moon_column(0.7, header("Latency", "延迟"))))
                    .children(rows.iter().map(|row| self.moon_overview_row(moon, row, cx))),
            ))
            .when(!active && moon.direct_root_path && !moon.waiting, |card| card.child(
                div().px_3().py_1().text_xs().text_color(theme.muted_foreground)
                    .child(self.local("A direct root path was reported for this World; the exact default path is not available.",
                        "此 World 已报告根节点直连，但没有可确认的默认路径。")),
            ))
    }

    fn moon_overview_row(
        &self,
        moon: &MoonEntry,
        row: &MoonOverviewRow<'_>,
        cx: &Context<Self>,
    ) -> Stateful<Div> {
        let theme = cx.theme();
        let world = moon.id.clone();
        let root = row.id.to_owned();
        let toggle = (world, root.clone());
        let has_endpoints = !row.endpoints.is_empty() && valid_hex(&root, &[10]);
        let expanded = self.moon.expanded.as_ref() == Some(&toggle);
        let icon = if expanded {
            "icons/chevron-down.svg"
        } else {
            "icons/chevron-right.svg"
        };
        let caption = if expanded {
            self.local("Collapse Moon endpoints", "折叠 Moon 端点")
        } else {
            self.local("Expand Moon endpoints", "展开 Moon 端点")
        };
        let local = match self.moon_probe_state(moon) {
            Some(MoonProbeState::Complete(Ok(rows))) => rows.as_slice(),
            _ => &[],
        };
        let now = std::time::Instant::now();
        let trusted: Vec<_> = row
            .default_path
            .into_iter()
            .flat_map(|path| {
                local
                    .iter()
                    .chain(&moon.observations)
                    .filter(move |sample| valid_path_sample(sample, path, now))
            })
            .collect();
        let count = endpoint_count_label(
            self.language,
            endpoint_count(&row.endpoints, row.default_path, &trusted),
        );
        let latency = trusted
            .iter()
            .filter_map(|sample| sample.row.elapsed_ms)
            .min();
        let (status, tone) = if row.default_path.is_some() {
            (self.local("Observed", "已观测"), theme.success)
        } else {
            (self.local("Not observed", "未观测"), theme.muted_foreground)
        };
        div()
            .id(format!("moon-overview-root-{}", row.id))
            .child(
                div()
                    .id(format!("moon-root-{}", row.id))
                    .flex()
                    .items_center()
                    .gap_1()
                    .py_1()
                    .text_sm()
                    .border_t_1()
                    .border_color(theme.border)
                    .child(
                        div()
                            .w(px(DISCLOSURE_WIDTH))
                            .flex()
                            .justify_center()
                            .flex_shrink_0()
                            .child(
                                Button::new("toggle-moon-root")
                                    .xsmall()
                                    .ghost()
                                    .icon(Icon::default().path(icon))
                                    .aria_expanded(expanded)
                                    .tooltip(caption)
                                    .accessibility_label(caption)
                                    .on_click(cx.listener(move |view, _, _, cx| {
                                        cx.stop_propagation();
                                        view.moon.expanded = (!expanded).then(|| toggle.clone());
                                        if !expanded && has_endpoints {
                                            view.check_speed_support(vec![root.clone()], false, cx);
                                        }
                                        cx.notify();
                                    })),
                            ),
                    )
                    .child(moon_column(
                        1.05,
                        div().when_else(
                            row.name.is_some(),
                            |part| {
                                part.child(
                                    chip(
                                        "moon-peer-name",
                                        row.name.unwrap_or_default().to_owned(),
                                        ChipRole::NodeName,
                                        theme,
                                    )
                                    .focusable(),
                                )
                            },
                            |part| part.child("—"),
                        ),
                    ))
                    .child(moon_column(
                        0.95,
                        chip("moon-root-id", row.id.to_owned(), ChipRole::Id, theme).focusable(),
                    ))
                    .child(moon_column(
                        2.3,
                        div()
                            .min_w_0()
                            .flex()
                            .flex_wrap()
                            .justify_center()
                            .items_center()
                            .gap_1()
                            .when_else(
                                row.default_path.is_some(),
                                |part| {
                                    part.child(
                                        chip(
                                            "moon-default-path",
                                            row.default_path
                                                .map(default_path_url)
                                                .unwrap_or_default(),
                                            ChipRole::Address,
                                            theme,
                                        )
                                        .focusable()
                                        .font_family(theme.mono_font_family.clone()),
                                    )
                                },
                                |part| part.child("—"),
                            )
                            .when(!count.is_empty(), |part| {
                                part.child(
                                    div()
                                        .text_xs()
                                        .text_color(theme.muted_foreground)
                                        .child(count),
                                )
                            }),
                    ))
                    .child(moon_column(
                        1.0,
                        status_badge(status, tone, theme.foreground),
                    ))
                    .child(moon_column(
                        0.7,
                        div()
                            .child(latency.map_or_else(|| "—".to_owned(), |ms| format!("{ms} ms"))),
                    )),
            )
            .when(expanded, |overview| {
                overview.child(self.moon_root_details(moon, row, cx))
            })
    }

    fn moon_root_details(
        &self,
        moon: &MoonEntry,
        row: &MoonOverviewRow<'_>,
        cx: &Context<Self>,
    ) -> Div {
        let theme = cx.theme();
        let root = row.id.to_owned();
        let has_endpoints = !row.endpoints.is_empty();
        div()
            .pl(px(DISCLOSURE_WIDTH + 8.))
            .pr_3()
            .py_2()
            .bg(theme.muted)
            .flex()
            .flex_col()
            .gap_2()
            .text_sm()
            .when_some(moon.seed.as_ref(), |detail, seed| {
                detail.child(
                    div()
                        .flex()
                        .items_center()
                        .gap_1()
                        .child(self.local("Seed", "种子节点"))
                        .child(value("moon-expanded-seed", seed.clone())),
                )
            })
            .when_some(moon.timestamp, |detail, revision| {
                let world = moon.id.clone();
                detail.child(
                    div().flex().flex_wrap().gap_2().child(
                        Button::new("probe-moon-root")
                            .small()
                            .outline()
                            .label(self.local("Check connectivity", "探测连通性"))
                            .disabled(
                                !has_endpoints
                                    || self.data.peers_refreshing
                                    || self.data.probing_moons(),
                            )
                            .on_click(cx.listener(move |view, _, _, cx| {
                                view.send(
                                    Action::ProbeMoon(
                                        world.clone(),
                                        revision,
                                        MoonProbeRequest {
                                            root: Some(root.clone()),
                                            ..MoonProbeRequest::default()
                                        },
                                    ),
                                    cx,
                                );
                            })),
                    ),
                )
            })
            .when(moon.endpoint_preference_supported, |detail| {
                let id = moon.id.clone();
                let preference = &moon.endpoint_preference;
                detail.child(
                    div()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .gap_2()
                        .when_else(
                            preference.is_some(),
                            |row| {
                                row.child(self.local(
                                    "Preferred with automatic fallback",
                                    "优先使用，失败自动回退",
                                ))
                                .when_some(
                                    preference.as_ref(),
                                    |part, choice| {
                                        part.child(value(
                                            "moon-preferred-endpoint",
                                            choice.endpoint.clone(),
                                        ))
                                    },
                                )
                            },
                            |row| {
                                row.child(
                                    self.local("Automatic endpoint selection", "自动选择端点"),
                                )
                            },
                        )
                        .when(preference.is_some(), |row| {
                            row.child(
                                Button::new("auto-moon-root")
                                    .small()
                                    .outline()
                                    .label(self.local("Restore automatic", "恢复自动"))
                                    .on_click(cx.listener(move |view, _, _, cx| {
                                        view.send(Action::SetMoonPreference(id.clone(), None), cx);
                                    })),
                            )
                        }),
                )
            })
            .when_else(
                has_endpoints,
                |detail| detail.child(self.moon_endpoint_table(moon, row.root, cx)),
                |detail| detail.child(self.local("No configured endpoints", "没有已配置的端点")),
            )
    }

    fn moon_probe_state(&self, moon: &MoonEntry) -> Option<&MoonProbeState> {
        self.data
            .moon_probes
            .get(&(moon.id.clone(), moon.timestamp?))
    }

    fn moon_endpoint_summary(
        &self,
        state: Option<&MoonProbeState>,
        observed: &[crate::management::TimedMoonProbe],
        root: Option<&str>,
        endpoint: &str,
        cx: &Context<Self>,
    ) -> (&'static str, Hsla, Option<u64>) {
        let theme = cx.theme();
        let now = std::time::Instant::now();
        if matches!(state, Some(MoonProbeState::Running)) {
            return (self.local("Testing…", "探测中…"), theme.warning, None);
        }
        let local = match state {
            Some(MoonProbeState::Complete(Ok(rows))) => rows.as_slice(),
            _ => &[],
        };
        let selected = |result: &&crate::management::TimedMoonProbe| {
            result.row.endpoint == endpoint && root.is_none_or(|root| result.row.root == root)
        };
        let latest = |rows: &[crate::management::TimedMoonProbe]| {
            endpoint_outcome(
                rows.iter()
                    .filter(selected)
                    .filter(|r| !r.stale(now))
                    .map(|r| &r.row),
            )
        };
        let (mut outcome, mut elapsed) = latest(local);
        let mut from_service = false;
        if outcome.is_none() {
            (outcome, elapsed) = latest(observed);
            from_service = outcome.is_some();
        }
        if outcome.is_none()
            && local
                .iter()
                .chain(observed)
                .filter(selected)
                .any(|r| r.stale(now))
        {
            return (self.local("Stale", "已过期"), theme.muted_foreground, None);
        }
        match (outcome, from_service) {
            (Some(MoonProbeOutcome::Verified), true) => (
                self.local("Service: verified", "服务记录：已验证"),
                theme.success,
                elapsed,
            ),
            (Some(MoonProbeOutcome::Unverified), true) => (
                self.local("Service: unverified", "服务记录：未验证"),
                theme.warning,
                None,
            ),
            (Some(_), true) => (
                self.local("Service: unavailable", "服务记录：不可用"),
                theme.danger,
                None,
            ),
            (Some(MoonProbeOutcome::Verified), false) => {
                (self.local("Verified", "已验证"), theme.success, elapsed)
            }
            (Some(MoonProbeOutcome::Unverified), false) => {
                (self.local("Unverified", "未验证"), theme.warning, None)
            }
            (Some(_), false) => (self.local("Unavailable", "不可用"), theme.danger, None),
            (None, _) => (
                self.local("Not tested", "未探测"),
                theme.muted_foreground,
                None,
            ),
        }
    }

    fn moon_observed_rows(&self, moon: &MoonEntry) -> &[crate::management::TimedMoonProbe] {
        self.snapshot()
            .and_then(|snapshot| snapshot.moons.as_ref()?.as_ref().ok())
            .and_then(|moons| {
                moons.iter().find(|current| {
                    current.id == moon.id
                        && current.timestamp == moon.timestamp
                        && current.signature == moon.signature
                })
            })
            .map_or(&[], |moon| moon.observations.as_slice())
    }

    fn moon_endpoint_table(&self, moon: &MoonEntry, root: &MoonRoot, cx: &Context<Self>) -> Div {
        let theme = cx.theme();
        let state = self.moon_probe_state(moon);
        let observed = self.moon_observed_rows(moon);
        let column = |width: f32, content: AnyElement| {
            div()
                .flex()
                .items_center()
                .justify_center()
                .flex_basis(px(0.))
                .flex_grow(width)
                .min_w_0()
                .child(content)
        };
        let action_column = |content: AnyElement| {
            div()
                .flex()
                .items_center()
                .justify_end()
                .w(px(match self.language {
                    Language::English => 206.,
                    Language::SimplifiedChinese => 155.,
                }))
                .flex_shrink_0()
                .child(content)
        };
        let speed_enabled = !moon.waiting
            && moon.timestamp.is_some()
            && self.snapshot().is_some_and(|snapshot| {
                snapshot.moon_speed_test && snapshot.networks.iter().any(authorized_for_speed_test)
            });
        let header = |text: &'static str| {
            div()
                .text_color(theme.muted_foreground)
                .child(text)
                .into_any_element()
        };
        div()
            .flex()
            .flex_col()
            .gap_2()
            .children(std::iter::once(root).map(|root| {
                let id = root.identity.split(':').next().unwrap_or(&root.identity);
                div()
                    .child(format!("{} {id}", self.local("Root node", "根节点")))
                    .child(
                        div()
                            .rounded_md()
                            .bg(theme.background)
                            .border_1()
                            .border_color(theme.border)
                            .overflow_hidden()
                            .child(
                                div()
                                    .flex()
                                    .gap_1()
                                    .p_2()
                                    .bg(theme.muted)
                                    .child(column(
                                        2.2,
                                        header(self.local("Endpoint", "端点")),
                                    ))
                                    .child(column(
                                        1.45,
                                        header(self.local("Connectivity", "连通性")),
                                    ))
                                    .child(column(1., header(self.local("Latency", "延迟"))))
                                    .child(action_column(header(self.local("Action", "操作")))),
                            )
                            .children(root_endpoints(moon, root).into_iter().enumerate().map(
                                |(index, url)| {
                                    let (status, color, elapsed) =
                                        self.moon_endpoint_summary(state, observed, Some(id), &url, cx);
                                    let preferred =
                                        moon.endpoint_preference.as_ref().is_some_and(|choice| {
                                            choice.root == id && choice.endpoint == url
                                        });
                                    let elapsed = elapsed
                                        .map_or_else(|| "—".to_owned(), |ms| format!("{ms} ms"));
                                    let choice = exact_speed_choice(
                                        &moon.id,
                                        id,
                                        &url,
                                        self.local("Root node", "根节点"),
                                    );
                                    let title = if moon.name.is_empty() {
                                        moon.id.clone()
                                    } else {
                                        format!("{} · {}", moon.name, moon.id)
                                    };
                                    let can_test = speed_enabled && valid_hex(id, &[10]);

                                    let preference = preference_change(id, &url, preferred);
                                    let can_prefer = moon.endpoint_preference_supported;
                                    let preference_world = moon.id.clone();
                                    let root_id = id.to_owned();
                                    let moon_id = moon.id.clone();
                                    let url_for_tooltip = url.clone();
                                    let moon = moon.clone();
                                    div()
                                    .id(format!("moon-endpoint-{}-{id}-{index}", moon.id))
                                    .flex()
                                    .items_center()
                                    .gap_1()
                                    .relative()
                                    .p_2()
                                    .border_t_1()
                                    .border_color(theme.border)
                                    .child(column(
                                        2.2,
                                        div()
                                            .min_w_0()
                                            .flex()
                                            .items_center()
                                            .gap_1()
                                            .child(chip(("moon-endpoint-value", index), url.clone(), ChipRole::Address, theme).text_sm())
                                            .child(
                                                Button::new(format!(
                                                    "moon-endpoint-details-{moon_id}-{id}-{index}",
                                                ))
                                                .xsmall()
                                                .ghost()
                                                .label("⋯")
                                                .accessibility_label(self.local("Endpoint details", "端点详情"))
                                                .tooltip(self.local("Endpoint details", "端点详情"))
                                                .on_click(cx.listener(
                                                    move |view, _, window, cx| {
                                                        view.open_moon_endpoints(
                                                            moon.clone(),
                                                            Some((root_id.clone(), url.clone())),
                                                            window,
                                                            cx,
                                                        )
                                                    },
                                                )),
                                            )
                                            .when(preferred, |cell| {
                                                cell.child(
                                                    div()
                                                        .text_xs()
                                                        .text_color(theme.info)
                                                        .child(self.local("Preferred", "首选")),
                                                )
                                            })
                                            .into_any_element(),
                                    ))
                                    .child(column(
                                        1.45,
                                        status_badge(status, color, theme.foreground)
                                            .into_any_element(),
                                    ))
                                    .child(column(1., div().child(elapsed).into_any_element()))
                                    .child(action_column(
                                        div().flex().items_center().gap_1().when(can_prefer, |actions| {
                                            actions.child(
                                                Button::new(format!("moon-prefer-{moon_id}-{id}-{index}"))
                                                    .xsmall()
                                                    .outline()
                                                    .label(if preferred {
                                                        self.local("Use auto", "恢复自动")
                                                    } else {
                                                        self.local("Prefer", "设为首选")
                                                    })
                                                    .tooltip(self.local(
                                                        "Use this endpoint first when reachable; otherwise fall back automatically.",
                                                        "端点可达时优先使用，否则自动回退。",
                                                    ))
                                                    .on_click(cx.listener(move |view, _, _, cx| {
                                                        cx.stop_propagation();
                                                        view.send(Action::SetMoonPreference(
                                                            preference_world.clone(), preference.clone(),
                                                        ), cx);
                                                    })),
                                            )
                                        }).child(
                                        speed_action(format!("moon-speed-row-{moon_id}-{id}-{index}"), cx)
                                        .label(self.local("Speed test", "测速"))
                                        .tooltip(url_for_tooltip)
                                        .disabled(!can_test)
                                        .on_click(cx.listener(move |view, _, window, cx| {
                                            cx.stop_propagation();
                                            view.open_speed_test(
                                                title.clone(),
                                                vec![choice.clone()],
                                                window,
                                                cx,
                                            );
                                        }))
                                        )
                                        .into_any_element(),
                                    ))
                                },
                            )),
                    )
            }))
    }

    fn open_moon_endpoints(
        &mut self,
        moon: MoonEntry,
        focus: Option<(String, String)>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(revision) = moon.timestamp else {
            return;
        };
        let key = (moon.id.clone(), revision);
        let view = cx.weak_entity();
        window.open_dialog(cx, move |dialog, _, cx| {
            let Some(view) = view.upgrade() else {
                return dialog;
            };
            view.update(cx, |view, cx| {
                let state = view.data.moon_probes.get(&key);
                let observed = view.moon_observed_rows(&moon);
                let mut detail = div()
                    .id("moon-endpoint-detail")
                    .max_h(px(300.))
                    .overflow_y_scroll()
                    .flex()
                    .flex_col()
                    .gap_3()
                    .text_sm();
                let endpoints = moon.roots.iter().flat_map(|root| {
                    let id = root.identity.split(':').next().unwrap_or(&root.identity);
                    root_endpoints(&moon, root)
                        .into_iter()
                        .map(move |endpoint| (id, endpoint))
                });
                for (root, endpoint) in endpoints.filter(|(root, endpoint)| {
                    focus
                        .as_ref()
                        .is_none_or(|focus| focus.0 == *root && focus.1 == *endpoint)
                }) {
                    let mut row = div()
                        .flex()
                        .flex_col()
                        .gap_1()
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap_1()
                                .font_family(cx.theme().mono_font_family.clone())
                                .child(value(
                                    format!("moon-dialog-url-{root}-{endpoint}"),
                                    endpoint.clone(),
                                ))
                                .child(copy_icon(
                                    format!("moon-dialog-copy-{root}-{endpoint}"),
                                    view.local("Copy endpoint", "复制端点"),
                                    endpoint.clone(),
                                )),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap_1()
                                .child(view.local("Root node", "根节点"))
                                .child(value(
                                    format!("moon-dialog-root-{root}-{endpoint}"),
                                    root.to_owned(),
                                )),
                        );
                    let own = match state {
                        Some(MoonProbeState::Complete(Ok(rows))) => rows.as_slice(),
                        _ => &[],
                    };
                    let from_service = !own.iter().any(|r| {
                        r.row.endpoint == endpoint
                            && r.row.root == root
                            && !r.stale(std::time::Instant::now())
                    });
                    let use_service = from_service
                        && observed
                            .iter()
                            .any(|r| r.row.endpoint == endpoint && r.row.root == root);
                    let results = if use_service { observed } else { own };
                    let source_label = if use_service {
                        view.local("Service observation · ", "服务记录 · ")
                    } else {
                        ""
                    };
                    {
                        for timed in results.iter().filter(|result| {
                            result.row.endpoint == endpoint && result.row.root == root
                        }) {
                            let result = &timed.row;
                            let stale = if timed.stale(std::time::Instant::now()) {
                                view.local(" · Stale", " · 已过期")
                            } else {
                                ""
                            };
                            let status = match result.outcome {
                                MoonProbeOutcome::Verified => {
                                    view.local("Moon verified", "已验证 Moon")
                                }
                                MoonProbeOutcome::Unverified => view.local(
                                    "TCP connected, Moon unverified",
                                    "TCP 已连接，Moon 未验证",
                                ),
                                MoonProbeOutcome::Refused => {
                                    view.local("Connection refused", "连接被拒绝")
                                }
                                MoonProbeOutcome::TimedOut => view.local("Timed out", "超时"),
                                MoonProbeOutcome::DnsFailed => {
                                    view.local("DNS lookup failed", "DNS 解析失败")
                                }
                                MoonProbeOutcome::Unavailable => {
                                    view.local("Path unavailable", "路径不可用")
                                }
                            };
                            row = row.child(format!(
                                "{source_label}{} · {} {status}{}{stale}",
                                result.root,
                                result
                                    .address
                                    .map(|address| address.to_string())
                                    .unwrap_or_default(),
                                result
                                    .elapsed_ms
                                    .map(|ms| format!(" · {ms} ms"))
                                    .unwrap_or_default()
                            ));
                        }
                    }
                    detail = detail.child(row);
                }
                if let Some(MoonProbeState::Complete(Err(error))) = state {
                    detail = detail.child(error.clone());
                } else if matches!(state, Some(MoonProbeState::Running)) {
                    detail = detail.child(view.local("Testing endpoints…", "正在探测端点…"));
                }
                let request = key.clone();
                let filter = MoonProbeRequest {
                    root: focus.as_ref().map(|focus| focus.0.clone()),
                    endpoint: focus.as_ref().map(|focus| focus.1.clone()),
                    ..MoonProbeRequest::default()
                };
                let choice = focus.as_ref().map(|(root, endpoint)| MoonPreference {
                    root: root.clone(),
                    endpoint: endpoint.clone(),
                });
                let can_change_preference = moon.endpoint_preference_supported && choice.is_some();
                let already_preferred = moon.endpoint_preference == choice;
                let world = moon.id.clone();
                dialog
                    .title(view.local("Moon endpoint connectivity", "Moon 端点连通性"))
                    .child(detail)
                    .footer(
                        div()
                            .flex()
                            .flex_wrap()
                            .gap_2()
                            .when(can_change_preference, |buttons| {
                                buttons.child(
                                    Button::new("prefer-moon-endpoint")
                                        .outline()
                                        .label(if already_preferred {
                                            view.local("Restore automatic", "恢复自动")
                                        } else {
                                            view.local("Prefer this endpoint", "优先使用此端点")
                                        })
                                        .on_click(cx.listener(move |view, _, window, cx| {
                                            view.send(
                                                Action::SetMoonPreference(
                                                    world.clone(),
                                                    if already_preferred {
                                                        None
                                                    } else {
                                                        choice.clone()
                                                    },
                                                ),
                                                cx,
                                            );
                                            window.close_dialog(cx);
                                        })),
                                )
                            })
                            .child(
                                Button::new("probe-moon-again")
                                    .primary()
                                    .label(view.local("Test this endpoint", "探测此端点"))
                                    .disabled(
                                        view.data.peers_refreshing || view.data.probing_moons(),
                                    )
                                    .on_click(cx.listener(move |view, _, _, cx| {
                                        view.send(
                                            Action::ProbeMoon(
                                                request.0.clone(),
                                                request.1,
                                                filter.clone(),
                                            ),
                                            cx,
                                        )
                                    })),
                            ),
                    )
            })
        });
    }

    fn open_moon_form(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        for input in [&self.moon.seed, &self.moon.world, &self.moon.name] {
            input.update(cx, |input, cx| input.set_value("", window, cx));
        }
        let hint = self.local("Same ID as the seed", "默认使用种子节点 ID");
        self.moon
            .world
            .update(cx, |world, cx| world.set_placeholder(hint, window, cx));
        self.moon.error = None;
        self.moon.import = false;
        self.moon.file = None;
        let view = cx.weak_entity();
        window.open_dialog(cx, move |dialog, _, cx| {
            let Some(view) = view.upgrade() else {
                return dialog;
            };
            view.update(cx, |view, cx| view.moon_dialog(dialog, cx))
        });
    }

    fn moon_dialog(&self, dialog: Dialog, cx: &Context<Self>) -> Dialog {
        let fields = div()
            .flex()
            .flex_col()
            .gap_3()
            .child(
                div().flex().gap_2().children(
                    [
                        (
                            "orbit-seed-mode",
                            self.local("Enter orbit information", "输入入轨信息"),
                            false,
                        ),
                        (
                            "orbit-file-mode",
                            self.local("Import .moon", "导入 .moon"),
                            true,
                        ),
                    ]
                    .map(|(id, label, import)| {
                        Button::new(id)
                            .small()
                            .label(label)
                            .when(import == self.moon.import, |button| button.primary())
                            .on_click(cx.listener(move |view, _, window, cx| {
                                view.moon.import = import;
                                view.moon.error = None;
                                cx.notify();
                                window.refresh();
                            }))
                    }),
                ),
            )
            .when(!self.moon.import, |section| {
                section
                    .child(Self::moon_field(
                        self.local("Seed node ID", "种子节点 ID"),
                        &self.moon.seed,
                    ))
                    .child(Self::moon_field(
                        self.local("Moon ID (optional)", "Moon ID（可选）"),
                        &self.moon.world,
                    ))
            })
            .when(self.moon.import, |section| {
                section.child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(
                            Button::new("choose-moon-file")
                                .small()
                                .outline()
                                .label(
                                    self.local(
                                        "Choose signed .moon file…",
                                        "选择已签名 .moon 文件…",
                                    ),
                                )
                                .on_click(cx.listener(|view, _, _, cx| view.choose_moon_file(cx))),
                        )
                        .when_some(
                            self.moon.file.as_deref().and_then(|path| path.file_name()),
                            |row, name| row.child(name.to_string_lossy().into_owned()),
                        ),
                )
            })
            .child(Self::moon_field(
                self.local("Display name (optional)", "显示名称（可选）"),
                &self.moon.name,
            ))
            .when_some(self.moon.error, |section, message| {
                section.child(div().text_sm().text_color(cx.theme().danger).child(message))
            });
        dialog
            .title(self.local("Add Moon", "添加 Moon"))
            .child(fields)
            .footer(
                div()
                    .flex()
                    .justify_end()
                    .gap_2()
                    .child(
                        Button::new("cancel-orbit")
                            .small()
                            .outline()
                            .label(self.local("Cancel", "取消"))
                            .on_click(|_, window, cx| window.close_dialog(cx)),
                    )
                    .child(
                        Button::new("submit-orbit")
                            .small()
                            .primary()
                            .label(self.local("Add", "添加"))
                            .on_click(
                                cx.listener(|view, _, window, cx| view.submit_moon(window, cx)),
                            ),
                    ),
            )
    }

    fn moon_field(label: &'static str, input: &Entity<InputState>) -> Div {
        div()
            .flex()
            .flex_col()
            .gap_1()
            .child(label)
            .child(Input::new(input))
    }

    fn choose_moon_file(&mut self, cx: &mut Context<Self>) {
        let selection = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some(
                self.local("Choose signed .moon file", "选择已签名 .moon 文件")
                    .into(),
            ),
        });
        cx.spawn(async move |view, cx| {
            let Ok(Ok(Some(paths))) = selection.await else {
                return;
            };
            let _ = view.update(cx, |view, cx| {
                view.moon.file = paths.into_iter().next();
                view.moon.error = None;
                cx.refresh_windows();
            });
        })
        .detach();
    }

    fn submit_moon(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let name = self.moon.name.read(cx).value().trim().to_owned();
        if name.len() > 256 || name.chars().any(char::is_control) {
            self.moon.error = Some(self.local(
                "Enter a shorter display name without control characters.",
                "请缩短显示名称并去除控制字符。",
            ));
            window.refresh();
            return;
        }
        let action = if self.moon.import {
            self.moon
                .file
                .clone()
                .map(|path| Action::ImportMoon { path, name })
                .ok_or(self.local("Choose a signed .moon file.", "请选择已签名 .moon 文件。"))
        } else {
            let seed = self.moon.seed.read(cx).value().trim().to_ascii_lowercase();
            let world = self.moon.world.read(cx).value().trim().to_ascii_lowercase();
            if default_world(&seed).is_none() {
                Err(self.local(
                    "Enter a nonzero 10-digit hexadecimal seed node ID.",
                    "请输入非零的 10 位十六进制种子节点 ID。",
                ))
            } else if !world.is_empty() && !valid_hex(&world, &[10, 16]) {
                Err(self.local(
                    "Enter a nonzero Moon ID with 10 or 16 hexadecimal digits.",
                    "请输入非零的 10 或 16 位十六进制 Moon ID。",
                ))
            } else {
                Ok(Action::OrbitMoon {
                    seed,
                    id: (!world.is_empty()).then_some(world),
                    name,
                })
            }
        };
        match action {
            Ok(action) => {
                self.send(action, cx);
                if self.feedback.is_none() {
                    window.close_dialog(cx);
                }
            }
            Err(error) => {
                self.moon.error = Some(error);
                window.refresh();
            }
        }
    }

    fn confirm_remove_moon(&mut self, id: String, window: &mut Window, cx: &mut Context<Self>) {
        let view = cx.weak_entity();
        let title = self.local("Remove Moon", "移除 Moon");
        let detail = self.local(
            "Remove this orbit from this node?",
            "从本机移除这条入轨配置？",
        );
        let cancel = self.local("Cancel", "取消");
        window.open_dialog(cx, move |dialog, _, _| {
            let view = view.clone();
            let remove = id.clone();
            dialog
                .title(title)
                .child(div().child(detail).child(div().child(id.clone())))
                .footer(
                    div()
                        .flex()
                        .justify_end()
                        .gap_2()
                        .child(
                            Button::new("cancel-remove-moon")
                                .small()
                                .outline()
                                .label(cancel)
                                .on_click(|_, window, cx| window.close_dialog(cx)),
                        )
                        .child(
                            Button::new("confirm-remove-moon")
                                .small()
                                .danger()
                                .label(title)
                                .on_click(move |_, window, cx| {
                                    let _ = view.update(cx, |view, cx| {
                                        view.send(Action::RemoveMoon(remove.clone()), cx)
                                    });
                                    window.close_dialog(cx);
                                }),
                        ),
                )
        });
    }
}

#[cfg(test)]
mod tests {
    use super::{default_world, exact_speed_choice, valid_hex};
    use crate::management::SpeedTestDestination;

    #[test]
    fn exact_speed_choice_does_not_inherit_the_rows_other_transport() {
        let world = "0000003101ed4506";
        let root = "3101ed4506";
        for endpoint in ["tcp://192.0.2.1:9993", "udp://[2001:db8::1]:9993"] {
            let choice = exact_speed_choice(world, root, endpoint, "Root node");
            assert_eq!(choice.label, endpoint);
            assert!(matches!(
                choice.destination,
                SpeedTestDestination::Moon {
                    world: w, root: r, endpoint: e
                } if w == world && r == root && e == endpoint
            ));
        }
    }

    #[test]
    fn uses_the_40_bit_seed_as_the_default_without_rewriting_an_override() {
        assert_eq!(
            default_world(" A2B3C4D5E6 ").as_deref(),
            Some("000000a2b3c4d5e6")
        );
        assert_eq!(default_world("0000000000"), None);
        assert_eq!(default_world("000000a2b3c4d5e6"), None);
        assert!(valid_hex("aB223344556677Cd", &[10, 16]));
        assert!(!valid_hex("0000000000000000", &[10, 16]));
    }
}

#[cfg(test)]
mod endpoint_row_tests {
    use super::preference_change;

    #[test]
    fn row_preference_preserves_exact_root_and_url_and_can_clear() {
        let url = "tcp://hk.example.org:9993";
        let request = preference_change("abcd", url, false).unwrap();
        assert_eq!(request.root, "abcd");
        assert_eq!(request.endpoint, url);
        assert!(preference_change("abcd", url, true).is_none());
    }
}

#[cfg(test)]
mod overview_tests {
    use super::{default_path_url, endpoint_count, endpoint_count_label, moon_overview_rows};
    use crate::management::{MoonEntry, Peer};
    use rusttier_i18n::Language;
    use rusttier_management_client::moon_probe::{MoonProbeTransport, MoonRootDefaultPath};
    use std::collections::BTreeSet;

    #[test]
    fn ipv6_transport_and_candidate_count_preserve_exact_default_path() {
        let path = MoonRootDefaultPath {
            root: "abcdef1234".into(),
            address: "[2001:db8::1]:9993".parse().unwrap(),
            transport: MoonProbeTransport::Tcp,
        };
        assert_eq!(default_path_url(&path), "tcp://[2001:db8::1]:9993");
        let mut endpoints = BTreeSet::from([
            "tcp://[2001:db8::1]:9993".to_owned(),
            "udp://[2001:db8::1]:9993".to_owned(),
            "tcp://candidate.example:9993".to_owned(),
        ]);
        assert_eq!(endpoint_count(&endpoints, None, &[]), (3, false));
        assert_eq!(endpoint_count(&endpoints, Some(&path), &[]), (2, true));
        endpoints.remove("tcp://[2001:db8::1]:9993");
        assert_eq!(endpoint_count(&endpoints, Some(&path), &[]), (2, false));
        let mut alternate = path.clone();
        alternate.transport = MoonProbeTransport::Udp;
        assert_eq!(default_path_url(&alternate), "udp://[2001:db8::1]:9993");
        assert_eq!(endpoint_count(&endpoints, Some(&alternate), &[]), (1, true));
        assert_eq!(
            endpoint_count_label(Language::English, (2, true)),
            "+2 endpoints"
        );
        assert_eq!(
            endpoint_count_label(Language::English, (2, false)),
            "2 endpoints"
        );
        assert_eq!(
            endpoint_count_label(Language::SimplifiedChinese, (1, true)),
            "+1 个端点"
        );
    }

    #[test]
    fn multiple_roots_use_only_their_own_observed_path_and_peer_name() {
        let mut moon: MoonEntry = serde_json::from_value(serde_json::json!({
            "id":"000000abcdef1234",
            "name":"Sample World",
            "waiting":false,
            "directRootPath":true,
            "timestamp":2,
            "roots":[
                {"identity":"abcdef1234:0:key","stableEndpoints":["2001:db8::1/9993"]},
                {"identity":"fedcba4321:0:key","stableEndpoints":[]},
                {"identity":"fedcba4321:0:key","stableEndpoints":[]}
            ],
            "rusttierEndpoints":{"fedcba4321":["tcp://candidate.example:9993"]},
            "endpointPreference":{"root":"fedcba4321","endpoint":"tcp://candidate.example:9993"}
        }))
        .unwrap();
        let peers = [Peer {
            address: "abcdef1234".into(),
            display_name: Some("Verified peer name".into()),
            role: "MOON".into(),
            latency: 43,
            paths: Vec::new(),
            network_ips: Vec::new(),
        }];
        moon.default_paths.push(MoonRootDefaultPath {
            root: "abcdef1234".into(),
            address: "[2001:db8::1]:9993".parse().unwrap(),
            transport: MoonProbeTransport::Udp,
        });
        let rows = moon_overview_rows(&moon, &peers);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].name, Some("Verified peer name"));
        assert_eq!(rows[0].default_path.unwrap().root, "abcdef1234");
        assert_eq!(rows[1].name, None);
        assert!(rows[1].default_path.is_none());
        assert!(rows[1].endpoints.contains("tcp://candidate.example:9993"));
        moon.waiting = true;
        assert!(moon_overview_rows(&moon, &peers).is_empty());
    }
}
