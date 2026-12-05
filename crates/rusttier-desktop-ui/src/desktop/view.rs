//! Render navigation and report live management snapshots to the window.

mod access;
mod diagnostics;
mod networks;
mod peers;

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::SyncSender;

use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::input::InputState;
use gpui_kit::component::table::{TableEvent, TableState};
use gpui_kit::component::{ActiveTheme, Sizable};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;
use rusttier_i18n::Language;

use crate::management::{Action, Snapshot, View, ViewUpdates};
use crate::strings::{Strings, localized};
use peers::PeerTable;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Page {
    Networks,
    Peers,
    Diagnostics,
}

pub(super) struct DesktopView {
    state_dir: PathBuf,
    language: Language,
    strings: &'static Strings,
    requests: SyncSender<Action>,
    data: Arc<View>,
    _updates: Task<()>,
    page: Page,
    selected_network: Option<String>,
    selected_peer: Option<String>,
    peer_table: Entity<TableState<PeerTable>>,
    leaving: Option<String>,
    joining: bool,
    join_id: Entity<InputState>,
    probe_address: Entity<InputState>,
    probe_port: Entity<InputState>,
    feedback: Option<String>,
    #[cfg(unix)]
    migration: Option<rusttier_management_client::migration::Report>,
    #[cfg(unix)]
    importing: bool,
}

impl DesktopView {
    pub(super) fn new(
        state_dir: PathBuf,
        language: Language,
        requests: SyncSender<Action>,
        mut published: ViewUpdates,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let data = published.borrow_and_update().clone();
        let peer_table = cx.new(|cx| {
            TableState::new(PeerTable::new(language), window, cx)
                .col_movable(false)
                .col_selectable(false)
                .select_on_modifier_click(false)
        });
        cx.subscribe(
            &peer_table,
            |view, table, event: &TableEvent, cx| match event {
                TableEvent::SelectRow(index) => {
                    view.selected_peer = table
                        .read(cx)
                        .delegate()
                        .peers
                        .get(*index)
                        .map(|peer| peer.address.clone());
                    cx.notify();
                }
                TableEvent::ClearSelection => {
                    view.selected_peer = None;
                    cx.notify();
                }
                TableEvent::ColumnWidthsChanged(widths) => table.update(cx, |table, cx| {
                    if table.delegate_mut().remember_widths(widths) {
                        table.refresh(cx);
                        cx.notify();
                    }
                }),
                _ => {}
            },
        )
        .detach();
        let updates = cx.spawn(async move |view, cx| {
            while published.changed().await.is_ok() {
                let current = published.borrow_and_update().clone();
                if view
                    .update(cx, |view, cx| {
                        view.data = current;
                        cx.notify();
                    })
                    .is_err()
                {
                    break;
                }
            }
        });
        cx.on_release(|view, _| {
            let _ = view.requests.try_send(Action::Peers(false));
        })
        .detach();
        Self {
            state_dir,
            language,
            strings: Strings::for_language(language),
            requests,
            data,
            _updates: updates,
            page: Page::Networks,
            selected_network: None,
            selected_peer: None,
            peer_table,
            leaving: None,
            joining: false,
            join_id: cx.new(|cx| InputState::new(window, cx).placeholder("8056c2e21c000001")),
            probe_address: cx.new(|cx| {
                InputState::new(window, cx).placeholder(localized(
                    language,
                    "Overlay IP",
                    "组网 IP",
                ))
            }),
            probe_port: cx.new(|cx| {
                InputState::new(window, cx).placeholder(localized(
                    language,
                    "TCP port (optional)",
                    "TCP 端口（可选）",
                ))
            }),
            feedback: None,
            #[cfg(unix)]
            migration: None,
            #[cfg(unix)]
            importing: false,
        }
    }

    fn send(&mut self, action: Action, cx: &mut Context<Self>) {
        self.feedback = self
            .requests
            .try_send(action)
            .err()
            .map(|_| self.strings.busy.to_owned());
        cx.notify();
    }

    fn local(&self, en: &'static str, zh: &'static str) -> &'static str {
        localized(self.language, en, zh)
    }

    fn snapshot(&self) -> Option<&Snapshot> {
        self.data
            .result
            .as_ref()
            .and_then(|result| result.as_ref().ok())
    }
}

impl Render for DesktopView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().clone();
        let node = self
            .snapshot()
            .map(|snapshot| snapshot.status.address.clone());
        let (state, state_color) = match &self.data.result {
            Some(Ok(snapshot)) => (
                self.strings.online_state(snapshot.status.online),
                if snapshot.status.online {
                    theme.success
                } else {
                    theme.muted_foreground
                },
            ),
            Some(Err(failure)) => (self.failure_title(failure), theme.warning),
            None => (self.strings.connecting, theme.muted_foreground),
        };
        let navigation = [
            (Page::Networks, "networks", self.local("Networks", "网络")),
            (Page::Peers, "peers", self.local("Peers", "对端")),
            (
                Page::Diagnostics,
                "diagnostics",
                self.local("Diagnostics", "诊断"),
            ),
        ];
        let notice = self
            .feedback
            .as_ref()
            .or(self.data.notice.as_ref())
            .cloned();
        let sidebar = div()
            .flex()
            .items_center()
            .gap_2()
            .children(navigation.into_iter().map(|(page, id, label)| {
                let button = Button::new(id).small().label(label);
                let button = if self.page == page {
                    button.primary()
                } else {
                    button.ghost()
                };
                button.on_click(cx.listener(move |view, _, _, cx| {
                    view.page = page;
                    view.send(Action::Peers(page == Page::Peers), cx);
                }))
            }));
        let content = match self.page {
            Page::Networks => self.networks(cx).into_any_element(),
            Page::Peers => self.peers(window, cx).into_any_element(),
            Page::Diagnostics => self.diagnostics(cx).into_any_element(),
        };
        div()
            .size_full()
            .flex()
            .flex_col()
            .bg(theme.background)
            .text_color(theme.foreground)
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .px_4()
                    .py_3()
                    .border_b_1()
                    .border_color(theme.border)
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_3()
                            .child(img(super::MARK).size(px(32.)))
                            .child(
                                div()
                                    .text_xl()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child("RustTierOne"),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_3()
                            .child(status_badge(state, state_color, theme.foreground))
                            .when_some(node, |row, address| {
                                let copy = address.clone();
                                row.child(
                                    Button::new("copy-node")
                                        .small()
                                        .outline()
                                        .label(address)
                                        .on_click(move |_, _, cx| {
                                            cx.write_to_clipboard(ClipboardItem::new_string(
                                                copy.clone(),
                                            ));
                                        }),
                                )
                            }),
                    ),
            )
            .child(
                div()
                    .px_4()
                    .py_2()
                    .border_b_1()
                    .border_color(theme.border)
                    .child(sidebar),
            )
            .child(
                div()
                    .id("main-content")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .p_4()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_3()
                            .children(self.connection_panel(cx))
                            .child(content),
                    ),
            )
            .when_some(notice, |window, notice| {
                window.child(
                    div()
                        .px_5()
                        .py_3()
                        .border_t_1()
                        .border_color(theme.border)
                        .text_sm()
                        .child(notice),
                )
            })
    }
}

fn status_badge(label: impl Into<SharedString>, color: Hsla, foreground: Hsla) -> Div {
    div()
        .flex()
        .items_center()
        .gap_1p5()
        .px_2()
        .py_0p5()
        .rounded_md()
        .bg(color.opacity(0.12))
        .text_color(foreground)
        .text_size(px(13.))
        .child(div().size(px(6.)).flex_none().rounded_full().bg(color))
        .child(label.into())
}
