//! Display discovered peers, their stable IDs, and the current physical paths.

use std::time::{SystemTime, UNIX_EPOCH};

use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::{ActiveTheme, Sizable};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;

use super::{DesktopView, status_badge};
use crate::management::Peer;

const ROLE_WIDTH: f32 = 76.;
const PATH_WIDTH: f32 = 124.;
const LATENCY_WIDTH: f32 = 68.;
const NODE_ID_WIDTH: f32 = 116.;

impl DesktopView {
    pub(super) fn peers(&self, cx: &Context<Self>) -> Div {
        let theme = cx.theme();
        let snapshot = self.snapshot();
        let peers = snapshot.map_or(&[][..], |snapshot| snapshot.peers.as_slice());
        let error = snapshot.and_then(|snapshot| snapshot.peer_error.as_ref());
        let show_names = peers.iter().any(|peer| peer.display_name.is_some());
        let selected = self
            .selected_peer
            .as_ref()
            .and_then(|id| peers.iter().find(|peer| &peer.address == id));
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
                page.child(
                    div()
                        .flex()
                        .flex_col()
                        .rounded_md()
                        .overflow_hidden()
                        .border_1()
                        .border_color(theme.border)
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap_2()
                                .px_3()
                                .py_1p5()
                                .bg(theme.muted)
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .when(show_names, |row| {
                                    row.child(div().flex_1().child(self.local("Name", "名称")))
                                })
                                .child(
                                    node_id_column(show_names)
                                        .pl_2()
                                        .child(self.local("Node ID", "节点 ID")),
                                )
                                .child(div().w(px(ROLE_WIDTH)).child(self.local("Role", "角色")))
                                .child(div().w(px(PATH_WIDTH)).child(self.local("Path", "路径")))
                                .child(
                                    div()
                                        .w(px(LATENCY_WIDTH))
                                        .text_right()
                                        .child(self.local("Latency", "延迟")),
                                ),
                        )
                        .children(peers.iter().map(|peer| {
                            self.peer_row(
                                peer,
                                selected.is_some_and(|chosen| chosen.address == peer.address),
                                show_names,
                                cx,
                            )
                        })),
                )
            })
            .when_some(selected, |page, peer| {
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

    fn peer_row(&self, peer: &Peer, selected: bool, show_names: bool, cx: &Context<Self>) -> Div {
        let theme = cx.theme();
        let id = peer.address.clone();
        let direct = peer
            .paths
            .iter()
            .any(|path| path.active && !path.expired && path.preferred);
        let path = if direct {
            self.local("Direct", "直连")
        } else {
            self.local("No preferred path", "暂无首选直连")
        };
        let role_color = match peer.role.as_str() {
            "PLANET" => theme.info,
            "MOON" => theme.magenta,
            _ => theme.muted_foreground,
        };
        let button = Button::new(SharedString::from(format!("peer-{id}")))
            .small()
            .label(id.clone())
            .font_family("monospace");
        let button = if selected {
            button.secondary()
        } else {
            button.ghost()
        };
        div()
            .flex()
            .items_center()
            .gap_2()
            .border_t_1()
            .border_color(theme.border)
            .px_3()
            .py_1()
            .when(selected, |row| row.bg(theme.accent.opacity(0.60)))
            .when(show_names, |row| {
                row.child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .text_sm()
                        .truncate()
                        .child(peer.display_name.clone().unwrap_or_else(|| "—".into())),
                )
            })
            .child(
                node_id_column(show_names)
                    .flex()
                    .child(button.on_click(cx.listener(move |view, _, _, cx| {
                        view.selected_peer =
                            (view.selected_peer.as_ref() != Some(&id)).then(|| id.clone());
                        cx.notify();
                    }))),
            )
            .child(div().w(px(ROLE_WIDTH)).flex().child(status_badge(
                peer.role.clone(),
                role_color,
                theme.foreground,
            )))
            .child(div().w(px(PATH_WIDTH)).flex().child(status_badge(
                path,
                if direct { theme.success } else { theme.warning },
                theme.foreground,
            )))
            .child(
                div()
                    .w(px(LATENCY_WIDTH))
                    .text_right()
                    .text_sm()
                    .child(if peer.latency < 0 {
                        "—".into()
                    } else {
                        format!("{} ms", peer.latency)
                    }),
            )
    }
}

fn node_id_column(show_names: bool) -> Div {
    if show_names {
        div().w(px(NODE_ID_WIDTH)).flex_none()
    } else {
        div().flex_1()
    }
}
