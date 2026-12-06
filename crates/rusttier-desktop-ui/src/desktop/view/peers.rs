//! Display discovered peers, their stable IDs, and the current physical paths.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use gpui_kit::base::ElementExt;
use gpui_kit::component::Size;
use gpui_kit::component::button::{Button, ButtonCustomVariant, ButtonVariants};
use gpui_kit::component::scroll::ScrollbarMode;
use gpui_kit::component::table::{Column, DataTable, TableDelegate, TableState};
use gpui_kit::component::{ActiveTheme, Sizable, WindowExt};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;
use rusttier_i18n::Language;

use super::{DesktopView, status_badge};
use crate::management::Peer;
use crate::strings::localized;

const COLUMNS: [PeerColumn; 6] = [
    PeerColumn::Name,
    PeerColumn::NodeId,
    PeerColumn::NetworkIp,
    PeerColumn::Role,
    PeerColumn::Path,
    PeerColumn::Latency,
];
const MIN_WIDTHS: [f32; 6] = [96., 104., 126., 78., 114., 68.];

#[derive(Clone, Copy)]
enum PeerColumn {
    Name,
    NodeId,
    NetworkIp,
    Role,
    Path,
    Latency,
}

pub(super) struct PeerTable {
    language: Language,
    pub(super) peers: Arc<Vec<Peer>>,
    longest_name: Option<usize>,
    viewport: Pixels,
    widths: [Pixels; 6],
    resized: [Option<Pixels>; 6],
}

impl PeerTable {
    pub(super) fn new(language: Language) -> Self {
        Self {
            language,
            peers: Arc::new(Vec::new()),
            longest_name: None,
            viewport: px(0.),
            widths: MIN_WIDTHS.map(px),
            resized: [None; 6],
        }
    }

    fn columns(&self) -> &'static [PeerColumn] {
        &COLUMNS[usize::from(self.longest_name.is_none())..]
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
            (self.longest_name.unwrap_or_default() as f32 / 16.).clamp(1.15, 1.8),
            1.0,
            1.26,
            0.88,
            1.26,
            0.86,
        ];
        let columns = self.columns();
        let all_resized = columns
            .iter()
            .all(|&column| self.resized[column as usize].is_some());
        // Once every column has a manual width, spread any extra space in
        // proportion to those widths so the table still grows with the window.
        let flex_weights = COLUMNS.map(|column| {
            let index = column as usize;
            if all_resized {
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
                        format!("{} …", entry.address).into()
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
    fn ip_cell(
        &self,
        peer: &Peer,
        label: SharedString,
        cx: &Context<TableState<Self>>,
    ) -> AnyElement {
        let theme = cx.theme();
        let ips = peer.network_ips.clone();
        let language = self.language;
        let id = peer.address.clone();
        let tint = ButtonCustomVariant::new(cx)
            .color(theme.info.opacity(0.14))
            .foreground(theme.foreground)
            .hover(theme.info.opacity(0.23))
            .active(theme.info.opacity(0.30));
        div()
            .size_full()
            .flex()
            .items_center()
            .justify_center()
            .px_1()
            .child(
                Button::new(SharedString::from(format!("peer-network-ips-{id}")))
                    .small()
                    .custom(tint)
                    .max_w_full()
                    .truncate()
                    .font_family(theme.mono_font_family.clone())
                    .label(label)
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
                                    div()
                                        .font_family(cx.theme().mono_font_family.clone())
                                        .child(id.clone()),
                                )
                                .child(
                                    div()
                                        .id("peer-ip-list")
                                        .max_h(px(320.))
                                        .overflow_y_scroll()
                                        .flex()
                                        .flex_col()
                                        .gap_2()
                                        .children(ips.iter().map(|entry| {
                                            div()
                                                .flex()
                                                .flex_wrap()
                                                .justify_between()
                                                .gap_2()
                                                .font_family(cx.theme().mono_font_family.clone())
                                                .text_sm()
                                                .child(entry.address.to_string())
                                                .child(
                                                    div()
                                                        .text_color(cx.theme().muted_foreground)
                                                        .child(entry.network_id.clone()),
                                                )
                                        })),
                                )
                                .footer(
                                    Button::new("close-peer-ips")
                                        .outline()
                                        .label(localized(language, "Close", "关闭"))
                                        .on_click(|_, window, cx| window.close_dialog(cx)),
                                )
                        });
                    }),
            )
            .into_any_element()
    }
}

impl TableDelegate for PeerTable {
    fn columns_count(&self, _: &App) -> usize {
        self.columns().len()
    }

    fn rows_count(&self, _: &App) -> usize {
        self.peers.len()
    }

    fn column(&self, index: usize, _: &App) -> Column {
        let column = self.columns()[index];
        Column::new(self.title(column), self.title(column))
            .min_width(MIN_WIDTHS[column as usize])
            .width(self.widths[column as usize])
            .text_center()
    }

    fn cell_label(&self, row: usize, column: usize, _: &App) -> Option<SharedString> {
        self.peers
            .get(row)
            .map(|peer| self.cell_text(peer, self.columns()[column]))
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
        let peer = &self.peers[row];
        let column = self.columns()[column];
        let label = self.cell_text(peer, column);
        if matches!(column, PeerColumn::NetworkIp) && !peer.network_ips.is_empty() {
            return self.ip_cell(peer, label, cx);
        }
        let theme = cx.theme();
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
        if !peers.is_empty() {
            self.peer_table.update(cx, |table, cx| {
                let delegate = table.delegate_mut();
                let peers_changed = !Arc::ptr_eq(&delegate.peers, &peers);
                if peers_changed {
                    delegate.peers = peers.clone();
                    if delegate.update_layout(delegate.viewport) {
                        table.refresh(cx);
                    }
                    if selected != table.selected_row() {
                        if let Some(index) = selected {
                            table.set_selected_row(index, cx);
                        } else {
                            table.clear_selection(cx);
                        }
                    }
                    cx.notify();
                }
            });
        }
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
                    Size::Small.table_row_height() * (peers.len().min(13) + 1) as f32 + px(6.);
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
            .when_some(selected.and_then(|index| peers.get(index)), |page, peer| {
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis() as u64;
                page.child(
                    div()
                        .flex()
                        .flex_col()
                        .gap_2()
                        .p_3()
                        .rounded_lg()
                        .border_1()
                        .border_color(theme.border)
                        .child(div().font_weight(FontWeight::SEMIBOLD).child(format!(
                            "{} · {}",
                            peer.display_name.as_deref().unwrap_or(&peer.address),
                            peer.role
                        )))
                        .when_some(
                            snapshot.and_then(|snapshot| snapshot.peer_names.as_ref()),
                            |detail, names| detail.child(self.alias_control(peer, names, cx)),
                        )
                        .children(peer.paths.iter().map(|path| {
                            let status = if path.expired {
                                self.local("Expired", "已过期")
                            } else if path.preferred {
                                self.local("Preferred", "首选")
                            } else {
                                self.local("Known", "已知")
                            };
                            let age = if path.last_receive == 0 {
                                "—".to_owned()
                            } else {
                                format!("{} s", now.saturating_sub(path.last_receive) / 1000)
                            };
                            div()
                                .flex()
                                .justify_between()
                                .gap_2()
                                .text_sm()
                                .child(path.address.clone())
                                .child(status)
                                .child(age)
                        }))
                        .when(peer.paths.is_empty(), |detail| {
                            detail.child(div().text_sm().child(
                                self.local("No physical path is recorded.", "尚无物理路径记录。"),
                            ))
                        }),
                )
            })
    }
}

#[cfg(test)]
mod tests {
    use super::{Arc, Language, Peer, PeerColumn, PeerTable, Pixels, px};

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
        assert_eq!(table.columns().len(), 5);
        assert_eq!(table.widths[id], px(188.));
    }

    #[test]
    fn wide_table_fills_its_viewport_and_scrolls_only_below_its_preferred_width() {
        let mut table = PeerTable::new(Language::English);
        assert!(table.update_layout(px(1240.)));
        let total: Pixels = table.widths[1..].iter().copied().sum();
        assert!((total - px(1240.)).abs() < px(0.01));
        assert!(!table.horizontally_overflows());

        let dragged = [px(164.), px(150.), px(124.), px(210.), px(88.)];
        assert!(table.remember_widths(&dragged));
        assert!(table.resized[1..].iter().all(Option::is_some));
        let total: Pixels = table.widths[1..].iter().copied().sum();
        assert!((total - px(1240.)).abs() < px(0.01));
        assert!(!table.horizontally_overflows());

        assert!(table.update_layout(px(600.)));
        assert_eq!(table.widths[1..], dragged);
        assert!(table.horizontally_overflows());
        assert!(table.update_layout(px(736.)));
        assert_eq!(table.widths[1..], dragged);
        assert!(!table.horizontally_overflows());
    }
}
