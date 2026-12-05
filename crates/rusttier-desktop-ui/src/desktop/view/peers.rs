//! Display discovered peers, their stable IDs, and the current physical paths.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use gpui_kit::component::Size;
use gpui_kit::component::scroll::ScrollbarMode;
use gpui_kit::component::table::{Column, DataTable, TableDelegate, TableState};
use gpui_kit::component::{ActiveTheme, Sizable};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;
use rusttier_i18n::Language;

use super::{DesktopView, status_badge};
use crate::management::Peer;
use crate::strings::localized;

const COLUMNS: [PeerColumn; 5] = [
    PeerColumn::Name,
    PeerColumn::NodeId,
    PeerColumn::Role,
    PeerColumn::Path,
    PeerColumn::Latency,
];
const MIN_WIDTHS: [f32; 5] = [96., 104., 78., 114., 68.];

#[derive(Clone, Copy)]
enum PeerColumn {
    Name,
    NodeId,
    Role,
    Path,
    Latency,
}

pub(super) struct PeerTable {
    language: Language,
    pub(super) peers: Arc<Vec<Peer>>,
    show_names: bool,
    viewport: Pixels,
    widths: [Pixels; 5],
    resized: [Option<Pixels>; 5],
}

impl PeerTable {
    pub(super) fn new(language: Language) -> Self {
        Self {
            language,
            peers: Arc::new(Vec::new()),
            show_names: false,
            viewport: px(0.),
            widths: MIN_WIDTHS.map(px),
            resized: [None; 5],
        }
    }

    fn columns(&self) -> &'static [PeerColumn] {
        &COLUMNS[usize::from(!self.show_names)..]
    }

    fn update_layout(&mut self, viewport: Pixels) -> bool {
        let show_names = self.peers.iter().any(|peer| peer.display_name.is_some());
        if viewport == self.viewport && show_names == self.show_names {
            return false;
        }
        self.viewport = viewport;
        self.show_names = show_names;
        self.distribute_widths();
        true
    }

    fn distribute_widths(&mut self) {
        let longest_name = self
            .peers
            .iter()
            .filter_map(|peer| peer.display_name.as_ref())
            .map(|name| name.chars().count())
            .max()
            .unwrap_or_default();
        let weights = [
            (longest_name as f32 / 16.).clamp(1.15, 1.8),
            1.0,
            0.88,
            1.26,
            0.86,
        ];
        let visible = usize::from(!self.show_names)..COLUMNS.len();
        let minimum: Pixels = visible
            .clone()
            .map(|index| self.resized[index].unwrap_or(px(MIN_WIDTHS[index])))
            .sum();
        let free_width = (self.viewport - minimum).max(px(0.));
        let total_weight: f32 = visible
            .clone()
            .filter(|&index| self.resized[index].is_none())
            .map(|index| weights[index])
            .sum();
        for index in visible {
            self.widths[index] = self.resized[index].unwrap_or_else(|| {
                px(MIN_WIDTHS[index]) + free_width * (weights[index] / total_weight)
            });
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
        let dragged = self.widths;
        self.distribute_widths();
        self.widths != dragged
    }

    fn title(&self, column: PeerColumn) -> &'static str {
        let (en, zh) = match column {
            PeerColumn::Name => ("Name", "名称"),
            PeerColumn::NodeId => ("Node ID", "节点 ID"),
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
            PeerColumn::Role => peer.role.clone().into(),
            PeerColumn::Path if direct(peer) => localized(self.language, "Direct", "直连").into(),
            PeerColumn::Path => {
                localized(self.language, "No preferred path", "暂无首选直连").into()
            }
            PeerColumn::Latency if peer.latency >= 0 => format!("{} ms", peer.latency).into(),
            PeerColumn::Latency => "—".into(),
        }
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
                    cell.font_family("monospace")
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
        let font = if matches!(column, PeerColumn::NodeId) {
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
        let badge_padding = if matches!(column, PeerColumn::Role | PeerColumn::Path) {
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
    pub(super) fn peers(&self, window: &Window, cx: &mut Context<Self>) -> Div {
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
            let viewport = (window.viewport_size().width - px(36.)).min(px(998.));
            self.peer_table.update(cx, |table, cx| {
                let delegate = table.delegate_mut();
                let peers_changed = !Arc::ptr_eq(&delegate.peers, &peers);
                if peers_changed {
                    delegate.peers = peers.clone();
                }
                let layout_changed = delegate.update_layout(viewport);
                if layout_changed {
                    table.refresh(cx);
                }
                if peers_changed && selected != table.selected_row() {
                    if let Some(index) = selected {
                        table.set_selected_row(index, cx);
                    } else {
                        table.clear_selection(cx);
                    }
                }
                if peers_changed || layout_changed {
                    cx.notify();
                }
            });
        }
        div()
            .flex()
            .flex_col()
            .gap_2()
            .max_w(px(1000.))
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
                page.child(
                    div().w_full().h(height).child(
                        DataTable::new(&self.peer_table)
                            .small()
                            .stripe(true)
                            .scrollbar_mode(ScrollbarMode::Always)
                            .accessibility_label(self.local("Discovered peers", "已知对端")),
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
        assert_eq!(table.columns().len(), 4);
        assert_eq!(table.widths[id], px(188.));
    }
}
