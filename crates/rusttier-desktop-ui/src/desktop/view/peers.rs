//! Display discovered peers, their stable IDs, and the current physical paths.

use super::values::{ChipRole, chip, value};

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use gpui_kit::base::ElementExt;
use gpui_kit::component::Size;
use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::scroll::ScrollbarMode;
use gpui_kit::component::table::{Column, DataTable, TableDelegate, TableState};
use gpui_kit::component::{ActiveTheme, Disableable, Icon, Sizable, WindowExt};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;
use rusttier_i18n::Language;
use rusttier_management_client::peer_speed_test::PeerSpeedTestSupport;

use super::{DesktopView, speed_test::speed_action, status_badge};
use crate::management::{Peer, PeerPath, SpeedSupportState};
use crate::strings::localized;

fn physical_path_groups(paths: &[PeerPath]) -> BTreeMap<&str, Vec<&PeerPath>> {
    let mut groups: BTreeMap<_, Vec<_>> = BTreeMap::new();
    for path in paths {
        groups.entry(path.address.as_str()).or_default().push(path);
    }
    groups
}

const DISCLOSURE_WIDTH: f32 = 28.;
const COLUMNS: [PeerColumn; 7] = [
    PeerColumn::Disclosure,
    PeerColumn::Name,
    PeerColumn::NodeId,
    PeerColumn::NetworkIp,
    PeerColumn::Role,
    PeerColumn::Path,
    PeerColumn::Latency,
];
const ANONYMOUS_COLUMNS: [PeerColumn; 6] = [
    PeerColumn::Disclosure,
    PeerColumn::NodeId,
    PeerColumn::NetworkIp,
    PeerColumn::Role,
    PeerColumn::Path,
    PeerColumn::Latency,
];
const MIN_WIDTHS: [f32; 7] = [DISCLOSURE_WIDTH, 96., 136., 126., 78., 114., 68.];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PeerColumn {
    Disclosure,
    Name,
    NodeId,
    NetworkIp,
    Role,
    Path,
    Latency,
}

enum PeerRow {
    Peer(usize),
    Detail { expanded: usize, detail: usize },
}

pub(super) struct PeerTable {
    language: Language,
    pub(super) peers: Arc<Vec<Peer>>,
    longest_name: Option<usize>,
    viewport: Pixels,
    widths: [Pixels; 7],
    resized: [Option<Pixels>; 7],
    expanded: Option<usize>,
    view: Option<WeakEntity<DesktopView>>,
}

impl PeerTable {
    pub(super) fn new(language: Language) -> Self {
        Self {
            language,
            peers: Arc::new(Vec::new()),
            longest_name: None,
            viewport: px(0.),
            widths: MIN_WIDTHS.map(px),
            resized: [None; 7],
            expanded: None,
            view: None,
        }
    }

    pub(super) fn attach(&mut self, view: WeakEntity<DesktopView>) {
        self.view = Some(view);
    }

    fn detail_count(&self) -> usize {
        self.expanded.map_or(0, |index| {
            1 + physical_path_groups(&self.peers[index].paths).len().max(1)
        })
    }

    fn visible_row(&self, row: usize) -> Option<PeerRow> {
        if let Some(expanded) = self.expanded
            && row > expanded
        {
            let detail = row - expanded - 1;
            let count = self.detail_count();
            if detail < count {
                return Some(PeerRow::Detail { expanded, detail });
            }
            return (row - count < self.peers.len()).then_some(PeerRow::Peer(row - count));
        }
        (row < self.peers.len()).then_some(PeerRow::Peer(row))
    }

    fn columns(&self) -> &'static [PeerColumn] {
        if self.longest_name.is_none() {
            &ANONYMOUS_COLUMNS
        } else {
            &COLUMNS
        }
    }

    fn update_layout(&mut self, viewport: Pixels) -> bool {
        let longest_name = self
            .peers
            .iter()
            .filter_map(|peer| peer.display_name.as_ref())
            .map(|name| name.chars().count())
            .max();
        if viewport == self.viewport && longest_name == self.longest_name {
            return false;
        }
        self.viewport = viewport;
        self.longest_name = longest_name;
        self.distribute_widths();
        true
    }

    fn preferred_width(&self, column: PeerColumn) -> Pixels {
        let index = column as usize;
        self.resized[index].unwrap_or(px(MIN_WIDTHS[index]))
    }

    fn preferred_table_width(&self) -> Pixels {
        self.columns()
            .iter()
            .map(|&column| self.preferred_width(column))
            .sum()
    }

    pub(super) fn horizontally_overflows(&self) -> bool {
        self.viewport > px(0.) && self.preferred_table_width() > self.viewport
    }

    fn distribute_widths(&mut self) {
        let weights = [
            0.,
            (self.longest_name.unwrap_or_default() as f32 / 16.).clamp(1.15, 1.8),
            1.0,
            1.26,
            0.88,
            1.26,
            0.86,
        ];
        let columns = self.columns();
        let all_resized = columns.iter().all(|&column| {
            column == PeerColumn::Disclosure || self.resized[column as usize].is_some()
        });
        // Once every column has a manual width, spread any extra space in
        // proportion to those widths so the table still grows with the window.
        let flex_weights = COLUMNS.map(|column| {
            let index = column as usize;
            if column == PeerColumn::Disclosure {
                0.
            } else if all_resized {
                self.preferred_width(column) / px(1.)
            } else if self.resized[index].is_none() {
                weights[index]
            } else {
                0.
            }
        });
        let mut remaining = (self.viewport - self.preferred_table_width()).max(px(0.));
        let mut remaining_weight: f32 = columns
            .iter()
            .map(|&column| flex_weights[column as usize])
            .sum();
        for &column in columns {
            let index = column as usize;
            let weight = flex_weights[index];
            let mut width = self.preferred_width(column);
            if weight > 0. && remaining_weight > 0. {
                let extra = remaining * (weight / remaining_weight).min(1.);
                width += extra;
                remaining -= extra;
                remaining_weight -= weight;
            }
            self.widths[index] = width;
        }
    }

    pub(super) fn remember_widths(&mut self, widths: &[Pixels]) -> bool {
        for (&column, &width) in self.columns().iter().zip(widths) {
            if column == PeerColumn::Disclosure {
                continue;
            }
            let index = column as usize;
            if width != self.widths[index] {
                self.widths[index] = width;
                self.resized[index] = Some(width);
            }
        }
        self.distribute_widths();
        self.columns()
            .iter()
            .map(|&column| self.widths[column as usize])
            .ne(widths.iter().copied())
    }

    fn title(&self, column: PeerColumn) -> &'static str {
        let (en, zh) = match column {
            PeerColumn::Disclosure => ("", ""),
            PeerColumn::Name => ("Name", "名称"),
            PeerColumn::NodeId => ("Node ID", "节点 ID"),
            PeerColumn::NetworkIp => ("Network IP", "网络内 IP"),
            PeerColumn::Role => ("Role", "角色"),
            PeerColumn::Path => ("Path", "路径"),
            PeerColumn::Latency => ("Latency", "延迟"),
        };
        localized(self.language, en, zh)
    }

    fn cell_text(&self, peer: &Peer, column: PeerColumn) -> SharedString {
        match column {
            PeerColumn::Disclosure => "".into(),
            PeerColumn::Name => peer
                .display_name
                .as_deref()
                .unwrap_or("—")
                .to_owned()
                .into(),
            PeerColumn::NodeId => peer.address.clone().into(),
            PeerColumn::NetworkIp => peer.network_ips.first().map_or_else(
                || "—".into(),
                |entry| {
                    if peer.network_ips.len() > 1 {
                        format!("{} ⋯", entry.address).into()
                    } else {
                        entry.address.to_string().into()
                    }
                },
            ),
            PeerColumn::Role => peer.role.clone().into(),
            PeerColumn::Path if direct(peer) => localized(self.language, "Direct", "直连").into(),
            PeerColumn::Path => {
                localized(self.language, "No preferred path", "暂无首选直连").into()
            }
            PeerColumn::Latency if peer.latency >= 0 => format!("{} ms", peer.latency).into(),
            PeerColumn::Latency => "—".into(),
        }
    }
    fn ip_cell(&self, peer: &Peer, cx: &Context<TableState<Self>>) -> AnyElement {
        let theme = cx.theme();
        let ips = peer.network_ips.clone();
        let language = self.language;
        let id = peer.address.clone();
        div()
            .size_full()
            .flex()
            .items_center()
            .justify_center()
            .px_1()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_1()
                    .min_w_0()
                    .max_w_full()
                    .child(
                        chip(
                            format!("peer-network-ip-{id}"),
                            ips[0].address.to_string(),
                            ChipRole::Address,
                            theme,
                        )
                        .font_family(theme.mono_font_family.clone())
                        .focusable(),
                    )
                    .child(
                        Button::new(SharedString::from(format!("peer-network-ips-{id}")))
                            .xsmall()
                            .flex_shrink_0()
                            .ghost()
                            .label("⋯")
                            .tooltip(localized(
                                language,
                                "Network IP addresses",
                                "网络内 IP 地址",
                            ))
                            .accessibility_label(localized(
                                language,
                                "Network IP addresses",
                                "网络内 IP 地址",
                            ))
                            .on_click(move |_, window, cx| {
                                cx.stop_propagation();
                                let ips = ips.clone();
                                let id = id.clone();
                                window.open_dialog(cx, move |dialog, _, cx| {
                                    dialog
                                        .title(localized(
                                            language,
                                            "Network IP addresses",
                                            "网络内 IP 地址",
                                        ))
                                        .child(
                                            value("peer-ip-dialog-node-id", id.clone())
                                                .font_family(cx.theme().mono_font_family.clone()),
                                        )
                                        .child(
                                            div()
                                                .id("peer-ip-list")
                                                .max_h(px(320.))
                                                .overflow_y_scroll()
                                                .flex()
                                                .flex_col()
                                                .gap_2()
                                                .children(ips.iter().enumerate().map(
                                                    |(index, entry)| {
                                                        div()
                                                            .flex()
                                                            .flex_wrap()
                                                            .justify_between()
                                                            .gap_2()
                                                            .font_family(
                                                                cx.theme().mono_font_family.clone(),
                                                            )
                                                            .text_sm()
                                                            .child(value(
                                                                ("peer-ip-dialog-address", index),
                                                                entry.address.to_string(),
                                                            ))
                                                            .child(
                                                                value(
                                                                    (
                                                                        "peer-ip-dialog-network-id",
                                                                        index,
                                                                    ),
                                                                    entry.network_id.clone(),
                                                                )
                                                                .text_color(
                                                                    cx.theme().muted_foreground,
                                                                ),
                                                            )
                                                    },
                                                )),
                                        )
                                        .footer(
                                            Button::new("close-peer-ips")
                                                .outline()
                                                .label(localized(language, "Close", "关闭"))
                                                .on_click(|_, window, cx| window.close_dialog(cx)),
                                        )
                                });
                            }),
                    ),
            )
            .into_any_element()
    }
}

impl PeerTable {
    fn detail_line(&self, peer: &Peer, index: usize, cx: &Context<TableState<Self>>) -> Div {
        let theme = cx.theme();
        let local = |en, zh| localized(self.language, en, zh);
        let row = div()
            .w_full()
            .h_full()
            .px_4()
            .flex()
            .items_center()
            .gap_3()
            .text_sm();
        let Some(view) = self.view.clone() else {
            return row;
        };
        if index == 0 {
            let id = peer.address.clone();
            let current = view.upgrade().and_then(|view| view.read(cx).snapshot());
            let names = current.and_then(|snapshot| snapshot.peer_names.as_ref());
            let speed_enabled = peer.role != "PLANET"
                && current.is_some_and(|snapshot| {
                    snapshot.peer_speed_test
                        && snapshot
                            .networks
                            .iter()
                            .any(super::speed_test::authorized_for_speed_test)
                });
            let support = view
                .upgrade()
                .and_then(|view| view.read(cx).speed_support_state(&id));
            let speed_available = speed_enabled
                && matches!(
                    support,
                    Some(SpeedSupportState::Complete(
                        PeerSpeedTestSupport::Confirmed { .. }
                    ))
                );
            let checking = matches!(support, Some(SpeedSupportState::Checking(_)));
            let support_hint = match support {
                Some(SpeedSupportState::Checking(_)) => local("Checking support…", "正在确认支持…"),
                Some(SpeedSupportState::Complete(
                    PeerSpeedTestSupport::Unauthorized
                    | PeerSpeedTestSupport::SharedNetworkRequired,
                )) => local(
                    "A shared authorized network is required",
                    "需要双方已获授权的共享网络",
                ),
                Some(SpeedSupportState::Complete(PeerSpeedTestSupport::Confirmed { .. })) => local(
                    "Measure the current path to this peer",
                    "测量到该对端的当前路径",
                ),
                _ => local("Peer support unconfirmed", "对端支持尚未确认"),
            };
            let peer_to_test = peer.clone();
            let speed_view = view.clone();
            let retry_view = view.clone();
            let peer_to_check = peer.clone();
            let alias_label = if names.is_some_and(|names| names.peer_aliases.contains_key(&id)) {
                local("Edit local alias", "编辑本地别名")
            } else {
                local("Set local alias", "设置本地别名")
            };
            return row
                .child(
                    div()
                        .flex_1()
                        .truncate()
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(local("Physical paths", "物理路径")),
                )
                .when(names.is_some(), |row| {
                    row.child(
                        Button::new("edit-local-alias")
                            .small()
                            .outline()
                            .label(alias_label)
                            .on_click(move |_, window, cx| {
                                let _ = view.update(cx, |view, cx| {
                                    view.edit_peer_name(Some(id.clone()), window, cx);
                                });
                            }),
                    )
                })
                .child(
                    speed_action("peer-speed-test", cx)
                        .label(local("Speed test", "测速"))
                        .disabled(!speed_available)
                        .tooltip(support_hint)
                        .on_click(move |_, window, cx| {
                            cx.stop_propagation();
                            let _ = speed_view.update(cx, |view, cx| {
                                view.open_peer_speed_test(peer_to_test.clone(), window, cx);
                            });
                        }),
                )
                .when(speed_enabled && !speed_available, |row| {
                    row.child(
                        Button::new("check-peer-speed-support")
                            .small()
                            .outline()
                            .label(if checking {
                                local("Checking support…", "正在确认支持…")
                            } else {
                                local("Check support", "检查支持情况")
                            })
                            .disabled(checking)
                            .tooltip(support_hint)
                            .on_click(move |_, window, cx| {
                                cx.stop_propagation();
                                let _ = retry_view.update(cx, |view, cx| {
                                    view.open_peer_speed_test(peer_to_check.clone(), window, cx);
                                });
                            }),
                    )
                });
        }
        let groups = physical_path_groups(&peer.paths);
        let Some((address, paths)) = groups.into_iter().nth(index - 1) else {
            return row
                .text_color(theme.muted_foreground)
                .child(local("No physical path is recorded.", "尚无物理路径记录。"));
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let details = paths
            .iter()
            .map(|path| {
                let status = if path.expired {
                    local("Expired", "已过期")
                } else if path.preferred {
                    local("Preferred", "首选")
                } else if path.active {
                    local("Active", "活跃")
                } else {
                    local("Known", "已知")
                };
                let age = if path.last_receive == 0 {
                    "—".to_owned()
                } else {
                    format!("{} s", now.saturating_sub(path.last_receive) / 1000)
                };
                let mut detail = format!("{status} · {age}");
                if let Some(socket) = path.local_socket {
                    detail.push_str(&format!(" · {} {socket}", local("Socket", "套接字")));
                }
                if let Some(port) = path.local_port.filter(|port| *port != 0) {
                    detail.push_str(&format!(" · {} {port}", local("Local port", "本地端口")));
                }
                detail
            })
            .collect::<Vec<_>>()
            .join("\n");
        let expired = paths.iter().filter(|path| path.expired).count();
        let active = paths
            .iter()
            .filter(|path| path.active && !path.expired)
            .count();
        let preferred = paths.iter().any(|path| path.preferred && !path.expired);
        let summary = if matches!(self.language, Language::SimplifiedChinese) {
            format!("{} 条路径 · {active} 活跃 · {expired} 过期", paths.len())
        } else {
            format!(
                "{} paths · {active} active · {expired} expired",
                paths.len()
            )
        };
        row.child(
            div().flex_1().min_w_0().flex().child(
                chip(
                    ("peer-physical-address", index),
                    address.to_owned(),
                    ChipRole::Address,
                    theme,
                )
                .font_family(theme.mono_font_family.clone()),
            ),
        )
        .when(preferred, |row| row.child(local("Preferred", "首选")))
        .child(
            Button::new(("physical-path-details", index))
                .xsmall()
                .ghost()
                .label(summary)
                .tooltip(details),
        )
    }
}

impl TableDelegate for PeerTable {
    fn columns_count(&self, _: &App) -> usize {
        self.columns().len()
    }

    fn rows_count(&self, _: &App) -> usize {
        self.peers.len() + self.detail_count()
    }

    fn column(&self, index: usize, _: &App) -> Column {
        let column = self.columns()[index];
        let key = if column == PeerColumn::Disclosure {
            "disclosure"
        } else {
            self.title(column)
        };
        let definition = Column::new(key, self.title(column))
            .resizable(column != PeerColumn::Disclosure)
            .min_width(MIN_WIDTHS[column as usize])
            .width(self.widths[column as usize])
            .text_center();
        if column == PeerColumn::Disclosure {
            definition.fixed_left()
        } else {
            definition
        }
    }

    fn cell_label(&self, row: usize, column: usize, _: &App) -> Option<SharedString> {
        match self.visible_row(row)? {
            PeerRow::Peer(index) => {
                Some(self.cell_text(&self.peers[index], self.columns()[column]))
            }
            PeerRow::Detail { .. } => None,
        }
    }

    fn render_tr(
        &mut self,
        row: usize,
        _: &mut Window,
        cx: &mut Context<TableState<Self>>,
    ) -> Stateful<Div> {
        let item = div().id(("peer-row", row));
        match self.visible_row(row) {
            Some(PeerRow::Detail { expanded, detail }) => item
                .relative()
                .bg(if cx.theme().is_dark() {
                    rgb(0x203346)
                } else {
                    rgb(0xDFEDF8)
                })
                .child(
                    div()
                        .absolute()
                        .inset_0()
                        .pl(px(DISCLOSURE_WIDTH))
                        .child(self.detail_line(&self.peers[expanded], detail, cx)),
                ),
            Some(PeerRow::Peer(_)) => item,
            None => item,
        }
    }

    fn render_header(
        &mut self,
        _: &mut Window,
        cx: &mut Context<TableState<Self>>,
    ) -> Stateful<Div> {
        div().id("header").text_color(cx.theme().muted_foreground)
    }

    fn render_last_empty_col(
        &mut self,
        _: &mut Window,
        _: &mut Context<TableState<Self>>,
    ) -> impl IntoElement {
        // The table's default trailing spacer would scroll past fitted columns.
        div().w_0().flex_none()
    }

    fn render_td(
        &mut self,
        row: usize,
        column: usize,
        _: &mut Window,
        cx: &mut Context<TableState<Self>>,
    ) -> impl IntoElement {
        let Some(PeerRow::Peer(index)) = self.visible_row(row) else {
            return div().into_any_element();
        };
        let peer = &self.peers[index];
        let column = self.columns()[column];
        let label = self.cell_text(peer, column);
        if column == PeerColumn::NetworkIp {
            if !peer.network_ips.is_empty() {
                return self.ip_cell(peer, cx);
            }
            return div()
                .size_full()
                .flex()
                .items_center()
                .justify_center()
                .child(label)
                .into_any_element();
        }
        let theme = cx.theme();
        if matches!(column, PeerColumn::Name) && peer.display_name.is_some() {
            return div()
                .size_full()
                .flex()
                .items_center()
                .justify_center()
                .child(chip(
                    format!("peer-name-{}", peer.address),
                    label,
                    ChipRole::NodeName,
                    theme,
                ))
                .into_any_element();
        }
        if column == PeerColumn::NodeId {
            return div()
                .size_full()
                .flex()
                .items_center()
                .justify_center()
                .child(chip(
                    format!("peer-id-value-{}", peer.address),
                    label,
                    ChipRole::Id,
                    theme,
                ))
                .into_any_element();
        }
        if column == PeerColumn::Disclosure {
            let expanded = self.expanded == Some(index);
            let id = peer.address.clone();
            let view = self.view.clone();
            let (icon, caption) = if expanded {
                (
                    "icons/chevron-down.svg",
                    localized(self.language, "Collapse peer", "折叠对端"),
                )
            } else {
                (
                    "icons/chevron-right.svg",
                    localized(self.language, "Expand peer", "展开对端"),
                )
            };
            return div()
                .size_full()
                .flex()
                .justify_center()
                .items_center()
                .child(
                    Button::new(format!("expand-peer-{id}"))
                        .xsmall()
                        .ghost()
                        .icon(Icon::default().path(icon))
                        .tooltip(caption)
                        .accessibility_label(caption)
                        .aria_expanded(expanded)
                        .on_click(move |_, _, cx| {
                            cx.stop_propagation();
                            if let Some(view) = &view {
                                let _ = view.update(cx, |view, cx| view.toggle_peer(&id, cx));
                            }
                        }),
                )
                .into_any_element();
        }
        let color = match column {
            PeerColumn::Role => Some(match peer.role.as_str() {
                "PLANET" => theme.info,
                "MOON" => theme.magenta,
                _ => theme.muted_foreground,
            }),
            PeerColumn::Path => Some(if direct(peer) {
                theme.success
            } else {
                theme.warning
            }),
            _ => None,
        };
        if let Some(color) = color {
            div()
                .size_full()
                .flex()
                .items_center()
                .justify_center()
                .child(status_badge(label, color, theme.foreground))
                .into_any_element()
        } else {
            div()
                .w_full()
                .text_center()
                .truncate()
                .when(matches!(column, PeerColumn::NodeId), |cell| {
                    cell.font_family(theme.mono_font_family.clone())
                })
                .child(label)
                .into_any_element()
        }
    }

    fn fit_column(
        &mut self,
        column: usize,
        window: &mut Window,
        _: &mut Context<TableState<Self>>,
    ) -> Option<Pixels> {
        let column = self.columns()[column];
        if column == PeerColumn::Disclosure {
            return Some(px(DISCLOSURE_WIDTH));
        }
        let style = window.text_style();
        let font = if matches!(column, PeerColumn::NodeId | PeerColumn::NetworkIp) {
            font("monospace")
        } else {
            style.font()
        };
        let measure = |label: SharedString| {
            let run = TextRun {
                len: label.len(),
                font: font.clone(),
                color: style.color,
                background_color: None,
                underline: None,
                strikethrough: None,
            };
            window
                .text_system()
                .shape_line(label, px(14.), &[run], None)
                .width
        };
        let badge_padding = if matches!(
            column,
            PeerColumn::Role | PeerColumn::Path | PeerColumn::NetworkIp
        ) {
            px(28.)
        } else {
            px(0.)
        };
        std::iter::once(measure(self.title(column).into()))
            .chain(
                self.peers
                    .iter()
                    .map(|peer| measure(self.cell_text(peer, column)) + badge_padding),
            )
            .max()
    }
}

fn direct(peer: &Peer) -> bool {
    peer.paths
        .iter()
        .any(|path| path.active && !path.expired && path.preferred)
}

impl DesktopView {
    fn toggle_peer(&mut self, id: &str, cx: &mut Context<Self>) {
        self.selected_peer = (self.selected_peer.as_deref() != Some(id)).then(|| id.to_owned());
        if self.selected_peer.is_some()
            && self.snapshot().is_some_and(|snapshot| {
                snapshot
                    .peers
                    .iter()
                    .any(|peer| peer.address == id && peer.role != "PLANET")
            })
        {
            self.check_speed_support(vec![id.to_owned()], false, cx);
        }
        cx.notify();
    }

    pub(super) fn peers(&self, cx: &mut Context<Self>) -> Div {
        let theme = cx.theme().clone();
        let snapshot = self.snapshot();
        let peers = snapshot
            .map(|snapshot| snapshot.peers.clone())
            .unwrap_or_default();
        let error = snapshot.and_then(|snapshot| snapshot.peer_error.as_ref());
        let selected = self
            .selected_peer
            .as_ref()
            .and_then(|id| peers.iter().position(|peer| &peer.address == id));
        let row_count = self.peer_table.update(cx, |table, cx| {
            let delegate = table.delegate_mut();
            let peers_changed = !Arc::ptr_eq(&delegate.peers, &peers);
            let selection_changed = delegate.expanded != selected;
            delegate.expanded = selected;
            if peers_changed {
                delegate.peers = peers.clone();
                if delegate.update_layout(delegate.viewport) {
                    table.refresh(cx);
                }
            }
            let row_count = table.delegate().rows_count(cx);
            if peers_changed || selection_changed {
                cx.notify();
            }
            row_count
        });
        div()
            .flex()
            .flex_col()
            .gap_2()
            .w_full()
            .child(
                div()
                    .text_lg()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(self.local("Discovered peers", "已知对端")),
            )
            .when_some(error, |page, error| {
                let message = if peers.is_empty() {
                    self.local("Could not load peers.", "无法读取对端列表。")
                } else {
                    self.local(
                        "Could not refresh peers. Showing the last result.",
                        "无法刷新对端列表，正在显示上次的结果。",
                    )
                };
                page.child(
                    div()
                        .text_sm()
                        .text_color(theme.muted_foreground)
                        .child(format!("{message} {error}")),
                )
            })
            .when(
                peers.is_empty() && snapshot.is_some() && error.is_none(),
                |page| {
                    page.child(
                        div().text_sm().text_color(theme.muted_foreground).child(
                            self.local("No peers have been discovered yet.", "尚未发现对端。"),
                        ),
                    )
                },
            )
            .when(!peers.is_empty(), |page| {
                let height =
                    Size::Small.table_row_height() * (row_count.min(13) + 1) as f32 + px(6.);
                let horizontal_scroll =
                    self.peer_table.read(cx).delegate().horizontally_overflows();
                let table = self.peer_table.clone();
                let page_view = cx.weak_entity();
                page.child(
                    div()
                        .w_full()
                        .h(height)
                        .rounded(theme.radius)
                        .border_1()
                        .border_color(theme.border)
                        .child(
                            div()
                                .relative()
                                .size_full()
                                .on_prepaint(move |bounds, window, cx| {
                                    let viewport = bounds.size.width;
                                    if viewport == table.read(cx).delegate().viewport {
                                        return;
                                    }
                                    // The header is laid out before the virtual rows.
                                    // Apply both widths together on the next render.
                                    window.defer(cx, move |_, cx| {
                                        let changed = table.update(cx, |table, cx| {
                                            if !table.delegate_mut().update_layout(viewport) {
                                                return false;
                                            }
                                            if !table.delegate().horizontally_overflows() {
                                                table
                                                    .horizontal_scroll_handle
                                                    .set_offset(point(px(0.), px(0.)));
                                            }
                                            table.refresh(cx);
                                            cx.notify();
                                            true
                                        });
                                        if changed {
                                            let _ = page_view.update(cx, |_, cx| cx.notify());
                                        }
                                    });
                                })
                                .child(
                                    DataTable::new(&self.peer_table)
                                        .small()
                                        .stripe(true)
                                        .bordered(false)
                                        .scrollbar_mode(ScrollbarMode::Always)
                                        .scrollbar_visible(true, horizontal_scroll)
                                        .accessibility_label(
                                            self.local("Discovered peers", "已知对端"),
                                        ),
                                ),
                        ),
                )
            })
    }
}

#[cfg(test)]
mod tests {
    use super::DISCLOSURE_WIDTH;
    use super::{Arc, Language, Peer, PeerColumn, PeerRow, PeerTable, Pixels, px};

    #[test]
    fn detail_rows_are_inserted_after_the_expanded_peer() {
        let mut table = PeerTable::new(Language::English);
        table.peers = Arc::new(
            ["0123456789", "123456789a"]
                .map(|address| Peer {
                    address: address.into(),
                    display_name: None,
                    role: "LEAF".into(),
                    latency: -1,
                    paths: Vec::new(),
                    network_ips: Vec::new(),
                })
                .to_vec(),
        );
        table.expanded = Some(0);
        assert!(matches!(table.visible_row(0), Some(PeerRow::Peer(0))));
        assert!(matches!(
            table.visible_row(1),
            Some(PeerRow::Detail {
                expanded: 0,
                detail: 0
            })
        ));
        assert!(matches!(
            table.visible_row(2),
            Some(PeerRow::Detail {
                expanded: 0,
                detail: 1
            })
        ));
        assert!(matches!(table.visible_row(3), Some(PeerRow::Peer(1))));
        assert!(table.visible_row(4).is_none());
        table.expanded = None;
        assert!(matches!(table.visible_row(1), Some(PeerRow::Peer(1))));
        assert!(table.visible_row(2).is_none());
    }

    #[test]
    fn responsive_columns_share_width_and_keep_user_resizes() {
        let mut table = PeerTable::new(Language::English);
        table.peers = Arc::new(vec![Peer {
            address: "0123456789".into(),
            display_name: Some("A workstation with a long display name".into()),
            role: "LEAF".into(),
            latency: -1,
            paths: Vec::new(),
            network_ips: Vec::new(),
        }]);
        assert!(table.update_layout(px(900.)));
        let total: Pixels = table.widths.iter().copied().sum();
        assert!((total - px(900.)).abs() < px(1.));
        assert!(table.widths[PeerColumn::Name as usize] > table.widths[PeerColumn::Role as usize]);
        assert!(!table.update_layout(px(900.)));

        let id = PeerColumn::NodeId as usize;
        let mut dragged = table.widths;
        dragged[id] = px(188.);
        assert!(table.remember_widths(&dragged));
        let total: Pixels = table.widths.iter().copied().sum();
        assert!((total - px(900.)).abs() < px(1.));
        assert!(table.update_layout(px(740.)));
        assert_eq!(table.widths[id], px(188.));
        table.peers = Arc::default();
        assert!(table.update_layout(px(740.)));
        assert_eq!(table.columns().len(), 6);
        assert_eq!(table.widths[id], px(188.));
    }

    #[test]
    fn disclosure_is_the_fixed_first_column_with_or_without_names() {
        let mut table = PeerTable::new(Language::English);
        for name in [None, Some("c".into())] {
            table.peers = Arc::new(vec![Peer {
                address: "0123456789".into(),
                display_name: name,
                role: "LEAF".into(),
                latency: -1,
                paths: Vec::new(),
                network_ips: Vec::new(),
            }]);
            table.update_layout(px(1200.));
            assert_eq!(table.columns()[0], PeerColumn::Disclosure);
            let widths: Vec<_> = table
                .columns()
                .iter()
                .map(|column| table.widths[*column as usize])
                .collect();
            assert_eq!(widths[0], px(DISCLOSURE_WIDTH));
            table.expanded = Some(0);
            assert!(matches!(
                table.visible_row(1),
                Some(PeerRow::Detail {
                    expanded: 0,
                    detail: 0
                })
            ));
            table.expanded = None;
            assert!(table.visible_row(1).is_none());
        }
    }

    #[test]
    fn wide_table_fills_its_viewport_and_scrolls_only_below_its_preferred_width() {
        let mut table = PeerTable::new(Language::English);
        assert!(table.update_layout(px(1240.)));
        let total: Pixels = table
            .columns()
            .iter()
            .map(|column| table.widths[*column as usize])
            .sum();
        assert!((total - px(1240.)).abs() < px(0.01));
        assert!(!table.horizontally_overflows());

        let dragged = [
            px(DISCLOSURE_WIDTH),
            px(164.),
            px(150.),
            px(124.),
            px(210.),
            px(88.),
        ];
        assert!(table.remember_widths(&dragged));
        assert!(table.resized[2..].iter().all(Option::is_some));
        let total: Pixels = table
            .columns()
            .iter()
            .map(|column| table.widths[*column as usize])
            .sum();
        assert!((total - px(1240.)).abs() < px(0.01));
        assert!(!table.horizontally_overflows());

        assert!(table.update_layout(px(600.)));
        assert_eq!(
            table
                .columns()
                .iter()
                .map(|column| table.widths[*column as usize])
                .collect::<Vec<_>>(),
            dragged
        );
        assert!(table.horizontally_overflows());
        assert!(table.update_layout(px(736. + DISCLOSURE_WIDTH)));
        assert_eq!(
            table
                .columns()
                .iter()
                .map(|column| table.widths[*column as usize])
                .collect::<Vec<_>>(),
            dragged
        );
        assert!(!table.horizontally_overflows());
    }
}

#[cfg(test)]
mod path_groups_tests {
    use super::{PeerPath, physical_path_groups};

    #[test]
    fn same_remote_keeps_socket_identity_and_liveness() {
        let paths: Vec<PeerPath> = serde_json::from_value(serde_json::json!([
            {"address":"192.0.2.1/9993","active":true,"expired":false,"preferred":true,"lastReceive":1,"localSocket":0,"localPort":9993},
            {"address":"192.0.2.1/9993","active":false,"expired":true,"preferred":false,"lastReceive":0,"localSocket":7},
            {"address":"192.0.2.1/9994","active":false,"expired":false,"preferred":false,"lastReceive":0}
        ])).unwrap();
        let groups = physical_path_groups(&paths);
        let same = &groups["192.0.2.1/9993"];
        assert_eq!(groups.len(), 2);
        assert_eq!(same.len(), 2);
        assert_eq!(same[0].local_socket, Some(0));
        assert_eq!(same[0].local_port, Some(9993));
        assert!(same[0].preferred && !same[0].expired);
        assert_eq!(same[1].local_socket, Some(7));
        assert!(same[1].expired);
        assert_eq!(groups["192.0.2.1/9994"][0].local_socket, None);
    }
}
